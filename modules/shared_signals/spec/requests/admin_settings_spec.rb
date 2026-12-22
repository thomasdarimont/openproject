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

RSpec.describe "Shared Signals administration", :skip_csrf, type: :rails_request do
  let(:admin) { create(:admin) }
  let!(:provider) { create(:oidc_provider) }
  let(:settings) do
    { enabled: "true", provider: provider.slug, push_url: "https://openproject.example/ssf/push",
      scim_mapping: "none", event_actions: { "RiscAccountDisabled" => "lock" } }
  end

  before { login_as(admin) }

  context "with the SSO feature", with_ee: %i[sso_auth_providers] do
    it "renders the settings and persists valid administrator choices" do
      get "/admin/settings/authentication/ssf"
      expect(response).to have_http_status(:ok)
      expect(response.body).to include("RiscAccountDisabled", "ScimProvDeactivate")
      expect(Capybara.string(response.body))
        .to have_css("a.plugin-shared-signals-menu-item.op-menu--item-action.selected",
                     text: I18n.t("shared_signals.title"))

      patch "/admin/settings/authentication/ssf", params: { ssf: settings }
      expect(response).to redirect_to("/admin/settings/authentication/ssf")
      expect(Setting.shared_signals_ui.deep_stringify_keys).to include(
        "enabled" => "true", "provider" => provider.slug,
        "event_actions" => { "RiscAccountDisabled" => "lock" }
      )
      expect(SharedSignals::RegisterStreamJob).to have_been_enqueued
    end

    it "places Shared Signals next to OpenID Providers instead of in the login settings tabs" do
      get "/admin/settings/authentication"

      expect(response).to have_http_status(:ok)
      page = Capybara.string(response.body)
      expect(page).to have_link(
        I18n.t("shared_signals.title"),
        href: "/admin/settings/authentication/ssf",
        class: %w[plugin-shared-signals-menu-item op-menu--item-action]
      )
      expect(page).to have_no_css("a[href*='tab=ssf']")
      authentication = Redmine::MenuManager.items(:admin_menu).find { |item| item.name == :authentication }
      names = authentication.children.map(&:name)
      expect(names.index(:plugin_shared_signals)).to eq(names.index(:plugin_openid_connect) + 1)
    end

    it "rejects account actions for session events" do
      settings[:event_actions] = { "CaepSessionEstablished" => "delete" }
      patch "/admin/settings/authentication/ssf", params: { ssf: settings }

      expect(response).to redirect_to("/admin/settings/authentication/ssf")
      expect(flash[:error]).to be_present
      expect(Setting.shared_signals_ui).to be_empty
    end

    it "allows session actions for session events" do
      settings[:event_actions] = { "CaepSessionEstablished" => "logout_session" }
      allow(OpenProject::SharedSignals::OidcDiscovery).to receive(:token_endpoint).and_return("https://identity.example/token")

      patch "/admin/settings/authentication/ssf", params: { ssf: settings.merge(transmitter_issuer: "https://signals.example",
                                                                                oauth_issuer: "https://identity.example") }

      expect(flash[:error]).to be_nil
      expect(Setting.shared_signals_ui.deep_stringify_keys["event_actions"])
        .to eq("CaepSessionEstablished" => "logout_session")
    end

    it "rejects unknown actions" do
      settings[:event_actions]["RiscAccountDisabled"] = "unknown"
      patch "/admin/settings/authentication/ssf", params: { ssf: settings }

      expect(response).to redirect_to("/admin/settings/authentication/ssf")
      expect(flash[:error]).to be_present
      expect(Setting.shared_signals_ui).to be_empty
    end

    it "reports an attempt to register a disabled receiver" do
      post "/admin/settings/authentication/ssf/register"

      expect(response).to redirect_to("/admin/settings/authentication/ssf")
      expect(flash[:error]).to be_present
    end

    it "lists and creates named SSF receivers" do
      allow(OpenProject::SharedSignals::OidcDiscovery).to receive(:token_endpoint)
        .and_return("https://identity.example/token")

      get "/admin/settings/authentication/ssf"
      expect(response).to have_http_status(:ok)
      expect(response.body).to include(I18n.t("shared_signals.add_receiver"))

      post "/admin/settings/authentication/ssf", params: {
        ssf: settings.merge(name: "Keycloak", transmitter_issuer: "https://signals.example",
                            oauth_issuer: "https://identity.example", credentials_mode: "provider",
                            fallback_provider: provider.slug)
      }

      expect(response).to redirect_to("/admin/settings/authentication/ssf")
      receiver = SharedSignals::Receiver.find_by!(name: "Keycloak")
      expect(receiver.transmitter_issuer).to eq("https://signals.example")

      patch "/admin/settings/authentication/ssf/#{receiver.id}", params: {
        ssf: settings.merge(name: "Keycloak production", transmitter_issuer: "https://signals.example",
                            oauth_issuer: "https://identity.example", credentials_mode: "provider",
                            fallback_provider: provider.slug)
      }
      expect(receiver.reload.name).to eq("Keycloak production")

      delete "/admin/settings/authentication/ssf/#{receiver.id}"
      expect(response).to redirect_to("/admin/settings/authentication/ssf")
      expect(SharedSignals::Receiver.exists?(receiver.id)).to be(false)
    end

    it "changes stream status and requests stream verification" do
      receiver = SharedSignals::Receiver.create!(name: "Keycloak", enabled: true,
                                                 transmitter_issuer: "https://signals.example",
                                                 settings: { "enabled" => true, "transmitter_issuer" => "https://signals.example" })

      registry = instance_double(OpenProject::SharedSignals::ReceiverRegistry)
      allow(OpenProject::SharedSignals).to receive(:registry).and_return(registry)
      allow(registry).to receive(:update_stream_status!).with("https://signals.example", "paused", reason: nil)
      allow(registry).to receive(:request_stream_verification!).with("https://signals.example").and_return("state")

      post "/admin/settings/authentication/ssf/#{receiver.id}/stream-status", params: { status: "paused" }
      expect(response).to redirect_to("/admin/settings/authentication/ssf/#{receiver.id}/edit")
      expect(flash[:notice]).to be_present

      post "/admin/settings/authentication/ssf/#{receiver.id}/verify-stream"
      expect(response).to redirect_to("/admin/settings/authentication/ssf/#{receiver.id}/edit")
      expect(flash[:notice]).to be_present

      post "/admin/settings/authentication/ssf/#{receiver.id}/stream-status", params: { status: "invalid" }
      expect(flash[:error]).to be_present
    end

    it "deletes only the stream or also the receiver when requested" do
      receiver = SharedSignals::Receiver.create!(name: "Keycloak", enabled: true,
                                                 transmitter_issuer: "https://signals.example",
                                                 settings: { "enabled" => true, "transmitter_issuer" => "https://signals.example" })

      registry = instance_double(OpenProject::SharedSignals::ReceiverRegistry)
      allow(OpenProject::SharedSignals).to receive(:registry).and_return(registry)
      allow(registry).to receive(:delete_stream!).with("https://signals.example").and_return(true)

      post "/admin/settings/authentication/ssf/#{receiver.id}/delete-stream"
      expect(response).to redirect_to("/admin/settings/authentication/ssf/#{receiver.id}/edit")
      expect(SharedSignals::Receiver.exists?(receiver.id)).to be(true)

      delete "/admin/settings/authentication/ssf/#{receiver.id}"
      expect(response).to redirect_to("/admin/settings/authentication/ssf")
      expect(SharedSignals::Receiver.exists?(receiver.id)).to be(false)
    end

    it "forbids non-admins" do
      login_as(create(:user))
      get "/admin/settings/authentication/ssf"

      expect(response).to have_http_status(:forbidden)
    end

    it "stores a custom header encrypted and retains it when the field is left blank" do
      settings.merge!(authorization_mode: "custom", authorization_secret: "Bearer example", delivery_method: "push")
      patch "/admin/settings/authentication/ssf", params: { ssf: settings }

      stored = Setting.shared_signals_ui.deep_stringify_keys
      expect(stored["authorization_header_ciphertext"]).to be_present
      expect(stored.to_s).not_to include("Bearer example")
      expect(OpenProject::SharedSignals::Configuration.current.receiver_settings.dig("push", "expected-auth-header"))
        .to eq("Bearer example")
      get "/admin/settings/authentication/ssf"
      expect(response.body).not_to include("Bearer example")

      settings[:authorization_secret] = ""
      patch "/admin/settings/authentication/ssf", params: { ssf: settings }
      expect(Setting.shared_signals_ui["authorization_header_ciphertext"]).to eq(stored["authorization_header_ciphertext"])

      settings[:authorization_mode] = "none"
      patch "/admin/settings/authentication/ssf", params: { ssf: settings }
      expect(Setting.shared_signals_ui).not_to have_key("authorization_header_ciphertext")
    end

    it "rejects a missing custom header and an unavailable poll delivery" do
      settings.merge!(authorization_mode: "custom", authorization_secret: "", delivery_method: "push")
      patch "/admin/settings/authentication/ssf", params: { ssf: settings }
      expect(flash[:error]).to eq(I18n.t("shared_signals.authorization_header_required"))
      expect(Setting.shared_signals_ui).to be_empty

      settings.merge!(authorization_mode: "generated", delivery_method: "poll")
      patch "/admin/settings/authentication/ssf", params: { ssf: settings }
      expect(flash[:error]).to eq(I18n.t("shared_signals.poll_unavailable"))
      expect(Setting.shared_signals_ui).to be_empty
    end

    it "rejects control characters in a custom header" do
      settings.merge!(authorization_mode: "custom", authorization_secret: "Bearer example\r\nOther: value")
      patch "/admin/settings/authentication/ssf", params: { ssf: settings }

      expect(flash[:error]).to eq(I18n.t("shared_signals.invalid_authorization_header"))
      expect(Setting.shared_signals_ui).to be_empty
    end

    it "discovers the OAuth endpoint and stores separate credentials without exposing the secret" do
      settings.merge!(transmitter_issuer: "https://signals.example", oauth_issuer: "https://identity.example",
                      credentials_mode: "custom", client_id: "ssf-client", client_secret: "ssf-secret",
                      fallback_provider: provider.slug)
      allow(OpenProject::SharedSignals::OidcDiscovery).to receive(:token_endpoint)
        .and_return("https://identity.example/token")

      patch "/admin/settings/authentication/ssf", params: { ssf: settings }

      expect(flash[:error]).to be_nil
      expect(OpenProject::SharedSignals::OidcDiscovery).to have_received(:token_endpoint)
        .with("https://identity.example", allow_insecure_http: nil)
      stored = Setting.shared_signals_ui.deep_stringify_keys
      expect(stored.to_s).not_to include("ssf-secret")
      expect(OpenProject::SharedSignals::Configuration.current.receiver_settings).to include(
        "transmitter-issuer" => "https://signals.example",
        "oauth2" => hash_including("token-uri" => "https://identity.example/token",
                                   "client-id" => "ssf-client", "client-secret" => "ssf-secret")
      )
      get "/admin/settings/authentication/ssf"
      expect(response.body).not_to include("ssf-secret")

      settings[:client_secret] = ""
      patch "/admin/settings/authentication/ssf", params: { ssf: settings }
      expect(Setting.shared_signals_ui["client_secret_ciphertext"]).to eq(stored["client_secret_ciphertext"])
    end

    it "reuses a provider's credentials with the independently discovered OAuth endpoint" do
      settings.merge!(transmitter_issuer: "https://signals.example", oauth_issuer: "https://identity.example",
                      credentials_mode: "provider", fallback_provider: "")
      allow(OpenProject::SharedSignals::OidcDiscovery).to receive(:token_endpoint)
        .and_return("https://identity.example/token")

      patch "/admin/settings/authentication/ssf", params: { ssf: settings }

      expect(flash[:error]).to be_nil
      expect(OpenProject::SharedSignals::Configuration.current.receiver_settings["oauth2"]).to include(
        "token-uri" => "https://identity.example/token", "client-id" => provider.client_id,
        "client-secret" => provider.client_secret
      )
    end

    it "allows separate credentials without a configured login provider" do
      provider.update!(available: false)
      settings.merge!(provider: "", fallback_provider: "", transmitter_issuer: "https://signals.example",
                      oauth_issuer: "https://identity.example", credentials_mode: "custom",
                      client_id: "ssf-client", client_secret: "ssf-secret")
      allow(OpenProject::SharedSignals::OidcDiscovery).to receive(:token_endpoint)
        .and_return("https://identity.example/token")

      patch "/admin/settings/authentication/ssf", params: { ssf: settings }

      expect(flash[:error]).to be_nil
      expect(OpenProject::SharedSignals::Configuration.current.receiver_config).to be_present
      get "/admin/settings/authentication/ssf"
      expect(response).to have_http_status(:ok)
    end
  end
end
