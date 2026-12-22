# frozen_string_literal: true

#-- copyright
# OpenProject is an open source project management software.
# Copyright (C) the OpenProject GmbH
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License version 3.
#
# OpenProject is a fork of ChiliProject, which is a fork of Redmine. The copyright follows:
# Copyright (C) 2006-2013 Jean-Philippe Lang
# Copyright (C) 2010-2013 the ChiliProject Team
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#
# See COPYRIGHT and LICENSE files for more details.
#++

require "spec_helper"

RSpec.describe OpenProject::SharedSignals::Configuration do
  subject(:configuration) { described_class.new(settings) }

  let(:settings) { { "enabled" => true } }
  let!(:provider) { create(:oidc_provider, slug: "oidc-keycloak") }

  it "is switched off by default" do
    expect(described_class.new({})).not_to be_enabled
    expect(described_class.new(nil)).not_to be_enabled
    expect(described_class.current).not_to be_enabled
  end

  it "configures the receiver from the OpenID Connect provider",
     with_settings: { protocol: "https", host_name: "openproject.local" } do
    expect(configuration).to be_enabled
    expect(configuration.receiver_settings).to include(
      "transmitter-issuer" => provider.issuer,
      "stream" => hash_including("management" => "receiver", "events-requested" => ["CaepSessionRevoked"]),
      "push" => hash_including("endpoint-path" => "/auth/ssf/push",
                               "delivery-endpoint-url" => "https://openproject.local/auth/ssf/push",
                               "expected-auth-header" => a_string_matching(/\ABearer \h{64}\z/)),
      "oauth2" => { "token-uri" => provider.token_endpoint, "client-id" => provider.client_id,
                    "client-secret" => provider.client_secret, "scopes" => %w[ssf.read ssf.manage] },
      "revocation" => { "enabled" => false }
    )
    expect { configuration.receiver_config.validate }.not_to raise_error
  end

  context "with settings of the receiver as environment variables spell them" do
    let(:settings) do
      { "enabled" => true, "push_secret" => 12_345, "push_url" => "https://internal.local/ssf/push",
        "receiver" => { "allow_insecure_http" => true,
                        "stream" => { "events_requested" => %w[CaepSessionRevoked CaepCredentialChange] } } }
    end

    it "merges them over the derived ones" do
      expect(configuration.receiver_settings).to include("allow-insecure-http" => true)
      expect(configuration.receiver_settings["stream"])
        .to include("management" => "receiver", "events-requested" => %w[CaepSessionRevoked CaepCredentialChange])
      expect(configuration.receiver_settings["push"])
        .to include("delivery-endpoint-url" => "https://internal.local/ssf/push", "expected-auth-header" => "Bearer 12345")
    end
  end

  context "with several providers" do
    let!(:other) { create(:oidc_provider, slug: "oidc-other", issuer: "https://other.local/realms/master") }

    it "wants the transmitter named" do
      expect { configuration.provider }.to raise_error(described_class::Error, /OPENPROJECT_SSF_PROVIDER/)
      expect(described_class.new(settings.merge("provider" => "oidc-other")).transmitter_issuer).to eq other.issuer
      expect { described_class.new(settings.merge("provider" => "oidc-nope")).provider }.to raise_error(described_class::Error)
    end
  end

  it "has a fingerprint that follows the provider" do
    before = configuration.fingerprint
    provider.update!(client_secret: "rotated")

    expect(described_class.new(settings).fingerprint).not_to eq before
  end

  it "uses administrator event settings in preference to receiver overrides" do
    settings["receiver"] = { "stream" => { "events_requested" => ["CaepCredentialChange"] },
                             "push" => { "delivery_endpoint_url" => "https://old.example/ssf/push" } }
    ui = { "enabled" => false, "push_url" => "https://new.example/ssf/push",
           "event_actions" => { "RiscAccountDisabled" => "lock", "RiscAccountEnabled" => "observe" } }
    configured = described_class.new(settings, ui_settings: ui)

    expect(configured).not_to be_enabled
    expect(configured.receiver_settings.dig("stream", "events-requested")).to eq %w[RiscAccountDisabled RiscAccountEnabled]
    expect(configured.receiver_settings.dig("session-termination", "enabled")).to be false
    expect(configured.receiver_settings.dig("push", "delivery-endpoint-url")).to eq "https://new.example/ssf/push"
    expect(configured.fingerprint).not_to eq described_class.new(settings).fingerprint
  end

  it "configures the selected push authorization mode and overrides the receiver header" do
    settings["receiver"] = { "push" => { "expected_auth_header" => "Bearer old" } }
    ciphertext = described_class.encrypt_authorization_header("Bearer example")
    custom_settings = { "authorization_mode" => "custom", "authorization_header_ciphertext" => ciphertext }
    custom = described_class.new(settings, ui_settings: custom_settings)
    none = described_class.new(settings, ui_settings: { "authorization_mode" => "none" })
    generated = described_class.new(settings, ui_settings: { "authorization_mode" => "generated" })

    expect(ciphertext).not_to include("Bearer example")
    expect(custom.receiver_settings.dig("push", "expected-auth-header")).to eq "Bearer example"
    expect(none.receiver_settings.dig("push", "expected-auth-header")).to be_nil
    expect(generated.receiver_settings.dig("push", "expected-auth-header")).to match(/\ABearer \h{64}\z/)
    expect(custom.fingerprint).not_to eq none.fingerprint
  end

  it "rejects poll delivery until it is implemented" do
    configured = described_class.new(settings, ui_settings: { "delivery_method" => "poll" })

    expect { configured.receiver_settings }.to raise_error(described_class::Error, /push delivery/)
  end

  it "uses independent transmitter and OAuth settings with dedicated credentials" do
    settings["receiver"] = { "transmitter_issuer" => "https://old.example", "oauth2" => { "client_id" => "old" } }
    ui = { "transmitter_issuer" => "https://transmitter.example",
           "oauth_issuer" => "https://identity.example",
           "oauth_token_endpoint" => "https://identity.example/token",
           "credentials_mode" => "custom",
           "client_id" => "ssf-client",
           "client_secret_ciphertext" => described_class.encrypt_client_secret("ssf-secret"),
           "fallback_provider" => "" }
    configured = described_class.new(settings, ui_settings: ui)

    expect(configured.receiver_settings).to include(
      "transmitter-issuer" => "https://transmitter.example",
      "oauth2" => hash_including("token-uri" => "https://identity.example/token",
                                 "client-id" => "ssf-client", "client-secret" => "ssf-secret")
    )
    expect(configured.fallback_provider).to be_nil
  end

  it "matches subject issuers to a unique login provider and uses the fallback only without an issuer" do
    other = create(:oidc_provider, slug: "oidc-other", issuer: "https://other.example")
    configured = described_class.new(settings, ui_settings: { "fallback_provider" => provider.slug })
    subject = ->(issuer) { EasySsf::Subject.from_claims(EasySsf::Subjects.iss_sub(issuer, "user")) }

    expect(configured.subject_provider(subject.call(other.issuer))).to eq(other)
    expect(configured.subject_provider(subject.call("https://unknown.example"))).to be_nil
    expect(configured.subject_provider(EasySsf::Subject.from_claims(EasySsf::Subjects.email("user@example.com")))).to eq(provider)
    create(:oidc_provider, issuer: other.issuer)
    expect(configured.subject_provider(subject.call(other.issuer))).to be_nil
  end

  it "discovers the token endpoint only from metadata naming the configured issuer" do
    response = instance_double(HTTPX::Response, status: 200,
                                                json: { "issuer" => "https://identity.example/realm",
                                                        "token_endpoint" => "https://identity.example/token" })
    http = instance_double(HTTPX::Session)
    allow(OpenProject).to receive(:httpx).and_return(http)
    allow(http).to receive(:get).and_return(response)
    allow(OpenProject::SsrfProtection).to receive(:safe_ip?).with("identity.example").and_return(true)

    expect(OpenProject::SharedSignals::OidcDiscovery.token_endpoint("https://identity.example/realm"))
      .to eq("https://identity.example/token")
    expect(http).to have_received(:get).with("https://identity.example/realm/.well-known/openid-configuration")
    allow(response).to receive(:json).and_return({ "issuer" => "https://other.example",
                                                   "token_endpoint" => "https://identity.example/token" })
    expect { OpenProject::SharedSignals::OidcDiscovery.token_endpoint("https://identity.example/realm") }
      .to raise_error(described_class::Error, /issuer does not match/)
  end

  it "rejects a discovered token endpoint blocked by the SSRF policy" do
    response = instance_double(HTTPX::Response, status: 200,
                                                json: { "issuer" => "https://identity.example",
                                                        "token_endpoint" => "https://internal.example/token" })
    http = instance_double(HTTPX::Session)
    allow(OpenProject).to receive(:httpx).and_return(http)
    allow(http).to receive(:get).and_return(response)
    allow(OpenProject::SsrfProtection).to receive(:safe_ip?).with("internal.example").and_return(false)

    expect { OpenProject::SharedSignals::OidcDiscovery.token_endpoint("https://identity.example") }
      .to raise_error(described_class::Error, /SSRF policy/)
  end

  it "reports discovery network failures and invalid JSON" do
    http = instance_double(HTTPX::Session)
    failure = instance_double(HTTPX::ErrorResponse, error: IOError.new("connection failed"))
    allow(failure).to receive(:is_a?).with(HTTPX::ErrorResponse).and_return(true)
    allow(OpenProject).to receive(:httpx).and_return(http)
    allow(http).to receive(:get).and_return(failure)

    expect { OpenProject::SharedSignals::OidcDiscovery.token_endpoint("https://identity.example") }
      .to raise_error(described_class::Error, /connection failed/)

    response = instance_double(HTTPX::Response, status: 200)
    allow(response).to receive(:json) { MultiJson.load("{") }
    allow(http).to receive(:get).and_return(response)
    expect { OpenProject::SharedSignals::OidcDiscovery.token_endpoint("https://identity.example") }
      .to raise_error(described_class::Error, /OpenID Connect discovery failed/)
  end
end
