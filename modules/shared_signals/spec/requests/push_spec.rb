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
require "easy_ssf/testing"

# The whole way of a security event: the in-process test transmitter of easyssf-test plays
# Keycloak, signs a SET and it is posted to the push endpoint as Keycloak would.
RSpec.describe "SSF push endpoint", type: :rails_request do
  let(:transmitter) { EasySsf::Testing::TestTransmitter.new }
  let!(:provider) do
    create(:oidc_provider,
           slug: "oidc-keycloak",
           issuer: transmitter.issuer,
           token_endpoint: transmitter.token_url,
           client_id: EasySsf::Testing::CLIENT_ID,
           client_secret: EasySsf::Testing::CLIENT_SECRET)
  end
  let(:user) { create(:user, authentication_provider: provider, external_id: "alice-sub") }
  let!(:session) { user_session(user, sid: "sid-1") }
  let!(:other_session) { user_session(user, sid: "sid-2") }

  let(:background_worker) { OpenProject::SharedSignals::ReceiverRegistry.new(http_client: transmitter.client) }
  let(:web_worker) { OpenProject::SharedSignals::ReceiverRegistry.new(http_client: transmitter.client) }
  let(:authorization) { OpenProject::SharedSignals::Configuration.current.receiver_settings.dig("push", "expected-auth-header") }

  before do
    allow(OpenProject::SharedSignals).to receive(:registry).and_return(web_worker)
  end

  def user_session(user, sid:)
    plain = create(:user_session, user:)
    Sessions::UserSession.find_by!(session_id: plain.session_id).tap do |session|
      create(:user_session_link, oidc_session: sid, session:)
    end
  end

  def session_revoked(sid)
    subject = EasySsf::Subjects.complex_subject(user: EasySsf::Subjects.iss_sub(transmitter.issuer, "alice-sub"),
                                                session: EasySsf::Subjects.opaque(sid))
    claims = transmitter.set_claims("CaepSessionRevoked", subject)
    claims["aud"] = transmitter.streams.first.fetch("aud")
    transmitter.sign_set(claims)
  end

  def push(encoded_set, authorization: self.authorization)
    post "/auth/ssf/push", params: encoded_set,
                           headers: { "CONTENT_TYPE" => "application/secevent+jwt", "HTTP_AUTHORIZATION" => authorization }.compact
  end

  context "when switched off" do
    it "is not found" do
      push("x")
      expect(response).to have_http_status(:not_found)
    end
  end

  context "when switched on", with_settings: { shared_signals: { "enabled" => true } } do
    before { background_worker.register_streams! }

    it "registered a push stream for session-revoked events at the transmitter" do
      expect(transmitter.streams.size).to eq 1
      expect(transmitter.streams.first["events_requested"]).to eq [EasySsf::EventTypes::CAEP_SESSION_REVOKED]
      expect(transmitter.streams.first.dig("delivery", "endpoint_url")).to end_with("/auth/ssf/push")
    end

    it "ends the session the identity provider revoked, without a login and without a CSRF token" do
      push(session_revoked("sid-1"))

      expect(response).to have_http_status(:accepted)
      expect(Sessions::UserSession.pluck(:id)).to contain_exactly(other_session.id)
    end

    it "ends all sessions of the user when Keycloak revokes all of them" do
      push(session_revoked(EasySsf::ALL_SESSIONS))

      expect(response).to have_http_status(:accepted)
      expect(Sessions::UserSession.count).to eq 0
    end

    it "accepts a SET that is delivered again" do
      encoded_set = session_revoked("sid-1")
      2.times { push(encoded_set) }

      expect(response).to have_http_status(:accepted)
      expect(Sessions::UserSession.pluck(:id)).to contain_exactly(other_session.id)
    end

    it "refuses a transmitter that does not authenticate" do
      push(session_revoked("sid-1"), authorization: "Bearer wrong")

      expect(response).to have_http_status(:unauthorized)
      expect(Sessions::UserSession.count).to eq 2
    end

    it "refuses a SET that was issued for another receiver" do
      subject = EasySsf::Subjects.opaque("sid-1")
      push(transmitter.set("CaepSessionRevoked", subject))

      expect(response).to have_http_status(:bad_request)
      expect(Sessions::UserSession.count).to eq 2
    end

    it "leaves the SET for redelivery while the transmitter cannot be asked for the stream" do
      encoded_set = session_revoked("sid-1")
      transmitter.set_available(false)
      push(encoded_set)

      expect(response).to have_http_status(:service_unavailable)
      expect(Sessions::UserSession.count).to eq 2
    end
  end

  context "when switched on without a provider",
          with_settings: { shared_signals: { "enabled" => true, "provider" => "oidc-nope" } } do
    it "is unavailable" do
      push("x", authorization: "Bearer test")
      expect(response).to have_http_status(:service_unavailable)
    end
  end

  context "with a custom push authorization header" do
    before do
      encrypted = OpenProject::SharedSignals::Configuration.encrypt_authorization_header("Bearer example")
      with_settings(shared_signals: { "enabled" => true },
                    shared_signals_ui: { "authorization_mode" => "custom", "authorization_header_ciphertext" => encrypted })
      background_worker.register_streams!
    end

    it "accepts the configured header and rejects other headers" do
      push(session_revoked("sid-1"), authorization: "Bearer wrong")
      expect(response).to have_http_status(:unauthorized)
      push(session_revoked("sid-1"), authorization: "Bearer example")
      expect(response).to have_http_status(:accepted)
      expect(Sessions::UserSession.pluck(:id)).to contain_exactly(other_session.id)
    end

    it "sends the header when refreshing an existing stream" do
      stream_client = background_worker.receiver.transmitters.first.stream_client
      allow(stream_client).to receive(:update_stream).and_call_original

      background_worker.register_streams!
      expect(stream_client).to have_received(:update_stream)
        .with(anything, "delivery" => hash_including("authorization_header" => "Bearer example"))
    end

    it "updates an existing stream when the custom header changes" do
      stream_id = transmitter.streams.first.fetch("stream_id")
      encrypted = OpenProject::SharedSignals::Configuration.encrypt_authorization_header("Bearer replacement")
      with_settings(shared_signals: { "enabled" => true },
                    shared_signals_ui: { "authorization_mode" => "custom", "authorization_header_ciphertext" => encrypted })
      stream_client = background_worker.receiver.transmitters.first.stream_client
      allow(stream_client).to receive(:update_stream).and_call_original

      background_worker.register_streams!

      expect(stream_client).to have_received(:update_stream)
        .with(stream_id, "delivery" => hash_including("authorization_header" => "Bearer replacement"))
      push(session_revoked("sid-1"), authorization: "Bearer replacement")
      expect(response).to have_http_status(:accepted)
    end

    it "does not expose authorization headers echoed in transmitter errors" do
      stream_client = background_worker.receiver.transmitters.first.stream_client
      allow(stream_client).to receive(:update_stream)
        .and_raise(EasySsf::StreamError.new(400, nil, "invalid header Bearer example"))

      expect { background_worker.register_streams! }
        .to raise_error(EasySsf::StreamError) { |error| expect(error.message).not_to include("Bearer example") }
    end

    it "does not log echoed headers when looking up a stream" do
      messages = []
      allow(Rails.logger).to receive(:warn) { |message = nil, &block| messages << (message || block&.call).to_s }
      stream_client = web_worker.receiver.transmitters.first.stream_client
      allow(stream_client).to receive(:streams)
        .and_raise(EasySsf::StreamError.new(400, nil, "invalid header Bearer example"))

      web_worker.ensure_streams_known

      expect(messages.join).to include("HTTP status 400")
      expect(messages.join).not_to include("Bearer example")
    end
  end

  context "without push authorization" do
    before do
      with_settings(shared_signals: { "enabled" => true }, shared_signals_ui: { "authorization_mode" => "none" })
      background_worker.register_streams!
    end

    it "accepts a signed SET without a header but rejects invalid SETs" do
      push("invalid", authorization: nil)
      expect(response).to have_http_status(:bad_request)
      push(session_revoked("sid-1"), authorization: nil)
      expect(response).to have_http_status(:accepted)
      expect(Sessions::UserSession.pluck(:id)).to contain_exactly(other_session.id)
    end

    it "refreshes the stream without an authorization header" do
      stream_client = background_worker.receiver.transmitters.first.stream_client
      allow(stream_client).to receive(:update_stream).and_call_original

      background_worker.register_streams!

      delivery = { "method" => EasySsf::PUSH_URI, "endpoint_url" => anything }
      expect(stream_client).to have_received(:update_stream).with(anything, "delivery" => delivery)
    end
  end

  context "with administrator-managed event actions",
          with_settings: {
            shared_signals: { "enabled" => true },
            users_deletable_by_admins: true,
            shared_signals_ui: {
              "scim_mapping" => "provider_subject",
              "event_actions" => {
                "RiscAccountDisabled" => "lock",
                "RiscAccountEnabled" => "unlock",
                "RiscAccountPurged" => "delete",
                "ScimProvDeactivate" => "logout_user",
                "ScimProvActivate" => "logout_session",
                "ScimProvDelete" => "lock"
              }
            }
          } do
    before { background_worker.register_streams! }

    def send_event(event, subject, timestamp: 30.seconds.ago)
      claims = transmitter.set_claims_with_payload(event, subject, { "event_timestamp" => timestamp.to_i })
      claims["aud"] = transmitter.streams.first.fetch("aud")
      push(transmitter.sign_set(claims))
    end

    def oidc_subject
      EasySsf::Subjects.iss_sub(transmitter.issuer, "alice-sub")
    end

    it "locks and logs out a linked user, and unlocks only for a newer event" do
      time = 2.minutes.ago
      send_event("RiscAccountDisabled", oidc_subject, timestamp: time)
      expect(response).to have_http_status(:accepted)
      expect(user.reload).to be_locked
      expect(Sessions::UserSession.count).to eq 0

      send_event("RiscAccountEnabled", oidc_subject, timestamp: time - 1.second)
      expect(user.reload).to be_locked
      send_event("RiscAccountEnabled", oidc_subject, timestamp: time + 1.second)
      expect(response).to have_http_status(:accepted)
      expect(user.reload).to be_active
    end

    it "does not unlock an account changed after an SSF lock" do
      time = 2.minutes.ago
      send_event("RiscAccountDisabled", oidc_subject, timestamp: time)
      user.reload.update!(firstname: "Changed")
      send_event("RiscAccountEnabled", oidc_subject, timestamp: time + 1.second)

      expect(user.reload).to be_locked
    end

    it "does not undo a later administrator lock" do
      time = 2.minutes.ago
      send_event("RiscAccountDisabled", oidc_subject, timestamp: time)
      user.reload.update!(status: :active)
      user.update!(status: :locked)
      send_event("RiscAccountEnabled", oidc_subject, timestamp: time + 1.second)

      expect(user.reload).to be_locked
    end

    it "maps a SCIM externalId to a provider-linked user for logout" do
      subject = EasySsf::Subjects.scim("/Users/123", external_id: "alice-sub")
      send_event("ScimProvDeactivate", subject)

      expect(response).to have_http_status(:accepted)
      expect(Sessions::UserSession.count).to eq 0
      expect(user.reload).to be_active
    end

    it "applies a SCIM account action to a mapped linked user" do
      send_event("ScimProvDelete", EasySsf::Subjects.scim("/Users/123", external_id: "alice-sub"))

      expect(response).to have_http_status(:accepted)
      expect(user.reload).to be_locked
      expect(Sessions::UserSession.count).to eq 0
    end

    it "preserves a named session when mapping a SCIM user" do
      subject = EasySsf::Subjects.complex_subject(
        user: EasySsf::Subjects.scim("/Users/123", external_id: "alice-sub"),
        session: EasySsf::Subjects.opaque("sid-1")
      )
      send_event("ScimProvActivate", subject)

      expect(response).to have_http_status(:accepted)
      expect(Sessions::UserSession.pluck(:id)).to contain_exactly(other_session.id)
    end

    it "does not map SCIM users unless explicitly configured" do
      with_settings(shared_signals: { "enabled" => true },
                    shared_signals_ui: Setting.shared_signals_ui.merge("scim_mapping" => "none"))
      send_event("ScimProvDeactivate", EasySsf::Subjects.scim("/Users/123", external_id: "alice-sub"))

      expect(response).to have_http_status(:accepted)
      expect(Sessions::UserSession.count).to eq 2
    end

    it "maps an OpenProject user ID only when the user has a provider link" do
      with_settings(shared_signals: { "enabled" => true },
                    shared_signals_ui: Setting.shared_signals_ui.merge("scim_mapping" => "openproject_user_id"))
      unlinked = create(:user)
      unlinked_session = user_session(unlinked, sid: "sid-unlinked")
      send_event("ScimProvDeactivate", EasySsf::Subjects.scim("/Users/123", external_id: unlinked.id.to_s))
      expect(Sessions::UserSession.count).to eq 3

      send_event("ScimProvDeactivate", EasySsf::Subjects.scim("/Users/123", external_id: user.id.to_s))
      expect(response).to have_http_status(:accepted)
      expect(Sessions::UserSession.pluck(:id)).to contain_exactly(unlinked_session.id)
    end

    it "does not log out a user linked only to another provider with the same issuer" do
      with_settings(shared_signals: { "enabled" => true, "provider" => provider.slug },
                    shared_signals_ui: Setting.shared_signals_ui)
      other_provider = create(:oidc_provider, issuer: transmitter.issuer)
      other_user = create(:user, authentication_provider: other_provider, external_id: "alice-sub")
      other_provider_session = user_session(other_user, sid: "other-provider-sid")
      send_event("ScimProvDeactivate", EasySsf::Subjects.scim("/Users/123", external_id: "alice-sub"))

      expect(response).to have_http_status(:accepted)
      expect(Sessions::UserSession.pluck(:id)).to contain_exactly(other_provider_session.id)
    end

    it "does not act on a SCIM group or an unlinked identity" do
      send_event("ScimProvDeactivate", EasySsf::Subjects.scim("/Groups/123", external_id: "alice-sub"))
      expect(Sessions::UserSession.count).to eq 2
      send_event("ScimProvDeactivate", EasySsf::Subjects.scim("/Users/123", external_id: "other"))
      expect(Sessions::UserSession.count).to eq 2
    end

    it "does not unlock an account that was not locked by SSF" do
      user.update!(status: :locked)
      send_event("RiscAccountEnabled", oidc_subject)

      expect(response).to have_http_status(:accepted)
      expect(user.reload).to be_locked
    end

    it "does not lock users identified only by email" do
      send_event("RiscAccountDisabled", EasySsf::Subjects.email(user.mail))

      expect(response).to have_http_status(:accepted)
      expect(user.reload).to be_active
      expect(Sessions::UserSession.count).to eq 2
    end

    it "does not act on events from another configured transmitter" do
      token = instance_double(EasySsf::EventToken, issuer: "https://other.example")
      context = instance_double(EasySsf::EventContext,
                                event_token: token,
                                event_types: [EasySsf::EventTypes::RISC_ACCOUNT_DISABLED],
                                subject_for: EasySsf::Subject.from_claims(oidc_subject),
                                event_timestamp: Time.current)
      OpenProject::SharedSignals::EventHandler.new(OpenProject::SharedSignals::Configuration.current).handle(context)

      expect(user.reload).to be_active
      expect(Sessions::UserSession.count).to eq 2
    end

    it "deletes a linked user through the usual deletion service" do
      send_event("RiscAccountPurged", oidc_subject)

      expect(response).to have_http_status(:accepted)
      expect(user.reload).to be_deleted
      expect(Sessions::UserSession.count).to eq 0
      expect(Principals::DeleteJob).to have_been_enqueued.with(user)
    end

    it "does not delete a user when administrator deletion is disabled" do
      allow(Setting).to receive(:users_deletable_by_admins?).and_return(false)
      send_event("RiscAccountPurged", oidc_subject)

      expect(response).to have_http_status(:internal_server_error)
      expect(user.reload).to be_active
      expect(Sessions::UserSession.count).to eq 2
    end

    context "when the transmitter and subject issuers differ" do
      let(:login_issuer) { "https://login.example" }

      before do
        provider.update!(issuer: login_issuer)
        with_settings(
          shared_signals: { "enabled" => true, "provider" => provider.slug,
                            "receiver" => { "transmitter_issuer" => transmitter.issuer } },
          shared_signals_ui: { "fallback_provider" => provider.slug,
                               "scim_mapping" => "provider_subject",
                               "event_actions" => { "RiscAccountDisabled" => "lock",
                                                    "CaepSessionRevoked" => "logout_session",
                                                    "ScimProvDeactivate" => "lock" } }
        )
        background_worker.register_streams!
      end

      def push_event(event, subject)
        claims = transmitter.set_claims_with_payload(event, subject, { "event_timestamp" => 1.minute.ago.to_i })
        claims["aud"] = transmitter.streams.first.fetch("aud")
        push(transmitter.sign_set(claims))
      end

      it "locks a user identified by the login issuer rather than the transmitter issuer" do
        push_event("RiscAccountDisabled", EasySsf::Subjects.iss_sub(login_issuer, "alice-sub"))

        expect(response).to have_http_status(:accepted)
        expect(user.reload).to be_locked
        expect(Sessions::UserSession.count).to eq 0
      end

      it "ends only the session identified by the login issuer and session ID" do
        subject = EasySsf::Subjects.complex_subject(
          user: EasySsf::Subjects.iss_sub(login_issuer, "alice-sub"),
          session: EasySsf::Subjects.opaque("sid-1")
        )
        push_event("CaepSessionRevoked", subject)

        expect(response).to have_http_status(:accepted)
        expect(Sessions::UserSession.pluck(:id)).to contain_exactly(other_session.id)
      end

      it "does not act when the subject issuer matches multiple login providers" do
        create(:oidc_provider, issuer: login_issuer)
        push_event("RiscAccountDisabled", EasySsf::Subjects.iss_sub(login_issuer, "alice-sub"))

        expect(response).to have_http_status(:accepted)
        expect(user.reload).to be_active
        expect(Sessions::UserSession.count).to eq 2
      end

      it "uses the fallback provider for issuer-less SCIM subjects" do
        push_event("ScimProvDeactivate", EasySsf::Subjects.scim("/Users/123", external_id: "alice-sub"))

        expect(response).to have_http_status(:accepted)
        expect(user.reload).to be_locked
      end

      it "registers with dedicated credentials and processes events from an independent transmitter" do
        configuration = OpenProject::SharedSignals::Configuration
        with_settings(
          shared_signals: { "enabled" => true },
          shared_signals_ui: {
            "transmitter_issuer" => transmitter.issuer,
            "oauth_issuer" => "https://identity.example",
            "oauth_token_endpoint" => transmitter.token_url,
            "credentials_mode" => "custom",
            "client_id" => EasySsf::Testing::CLIENT_ID,
            "client_secret_ciphertext" => configuration.encrypt_client_secret(EasySsf::Testing::CLIENT_SECRET),
            "fallback_provider" => "",
            "event_actions" => { "RiscAccountDisabled" => "lock" }
          }
        )
        background_worker.register_streams!
        push_event("RiscAccountDisabled", EasySsf::Subjects.iss_sub(login_issuer, "alice-sub"))

        expect(response).to have_http_status(:accepted)
        expect(user.reload).to be_locked
      end
    end
  end
end
