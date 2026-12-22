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

RSpec.describe OpenProject::SharedSignals::SessionTerminator do
  subject(:terminator) { described_class.new(issuer:) }

  let(:issuer) { "https://keycloak.local/realms/master" }
  let!(:provider) { create(:oidc_provider, issuer:) }
  let!(:other_provider) { create(:oidc_provider, issuer: "https://other.local/realms/master") }

  let(:alice) { create(:user, mail: "alice@example.com", authentication_provider: provider, external_id: "alice-sub") }
  let(:bob) { create(:user, authentication_provider: provider, external_id: "bob-sub") }

  let!(:alice_browser) { user_session(alice, sid: "sid-a1") }
  let!(:alice_phone) { user_session(alice, sid: "sid-a2") }
  let!(:bob_browser) { user_session(bob, sid: "sid-b1") }

  def user_session(user, sid: nil)
    plain = create(:user_session, user:)
    Sessions::UserSession.find_by!(session_id: plain.session_id).tap do |session|
      create(:user_session_link, oidc_session: sid, session:) if sid
    end
  end

  def remaining_sessions
    Sessions::UserSession.pluck(:id)
  end

  def keycloak_subject(sub, sid, iss: issuer)
    EasySsf::Subject.from_claims(
      EasySsf::Subjects.complex_subject(user: EasySsf::Subjects.iss_sub(iss, sub),
                                        session: EasySsf::Subjects.opaque(sid))
    )
  end

  def subject_of(identifier)
    EasySsf::Subject.from_claims(identifier)
  end

  context "when the event names a session" do
    it "ends the session linked to that sid and its link" do
      expect(terminator.terminate_sessions(keycloak_subject("alice-sub", "sid-a1"))).to eq 1

      expect(remaining_sessions).to contain_exactly(alice_phone.id, bob_browser.id)
      expect(OpenIDConnect::UserSessionLink.pluck(:oidc_session)).to contain_exactly("sid-a2", "sid-b1")
    end

    it "ends nothing for a session it does not know, and nothing the second time" do
      expect(terminator.terminate_sessions(keycloak_subject("alice-sub", "sid-unknown"))).to eq 0
      expect(terminator.terminate_sessions(keycloak_subject("alice-sub", "sid-a1"))).to eq 1
      expect(terminator.terminate_sessions(keycloak_subject("alice-sub", "sid-a1"))).to eq 0

      expect(remaining_sessions).to contain_exactly(alice_phone.id, bob_browser.id)
    end

    it "ends nothing for a subject of another issuer" do
      subject = keycloak_subject("alice-sub", "sid-a1", iss: "https://other.local/realms/master")

      expect(terminator.terminate_sessions(subject)).to eq 0
      expect(remaining_sessions.size).to eq 3
    end

    it "ends nothing for a user who logged in with another provider" do
      carol = create(:user, authentication_provider: other_provider, external_id: "carol-sub")
      carol_browser = user_session(carol, sid: "sid-c1")

      expect(terminator.terminate_sessions(keycloak_subject("carol-sub", "sid-c1"))).to eq 0
      expect(remaining_sessions).to include(carol_browser.id)
    end

    it "deletes the autologin token the session was started with" do
      token = create(:autologin_token, user: alice)
      Sessions::AutologinSessionLink.create!(token:, session: alice_browser)
      other_token = create(:autologin_token, user: alice)

      expect(terminator.terminate_sessions(keycloak_subject("alice-sub", "sid-a1"))).to eq 1

      expect(Token::AutoLogin.where(user: alice)).to contain_exactly(other_token)
      expect(remaining_sessions).to contain_exactly(alice_phone.id, bob_browser.id)
    end

    it "takes a simple opaque identifier for a session" do
      expect(terminator.terminate_sessions(subject_of(EasySsf::Subjects.opaque("sid-a2")))).to eq 1
      expect(remaining_sessions).to contain_exactly(alice_browser.id, bob_browser.id)
    end
  end

  context "when the event names only a user" do
    let!(:alice_unlinked) { user_session(alice) }

    it "ends all sessions of the user when Keycloak revokes all of them" do
      subject = keycloak_subject("alice-sub", EasySsf::ALL_SESSIONS)

      expect(terminator.terminate_sessions(subject)).to eq 3
      expect(remaining_sessions).to contain_exactly(bob_browser.id)
    end

    it "finds the user by issuer and subject" do
      expect(terminator.terminate_sessions(subject_of(EasySsf::Subjects.iss_sub(issuer, "bob-sub")))).to eq 1
      expect(remaining_sessions).to contain_exactly(alice_browser.id, alice_phone.id, alice_unlinked.id)
    end

    it "finds the user by email address, ignoring case" do
      expect(terminator.terminate_sessions(subject_of(EasySsf::Subjects.email("Alice@Example.com")))).to eq 3
      expect(remaining_sessions).to contain_exactly(bob_browser.id)
    end

    it "deletes the autologin tokens of the user" do
      create(:autologin_token, user: alice)
      bob_token = create(:autologin_token, user: bob)

      terminator.terminate_sessions(subject_of(EasySsf::Subjects.iss_sub(issuer, "alice-sub")))

      expect(Token::AutoLogin.all).to contain_exactly(bob_token)
    end

    it "ends nothing for a user of another issuer or another provider" do
      create(:user, authentication_provider: other_provider, external_id: "alice-sub").then { |user| user_session(user) }

      expect(terminator.terminate_sessions(subject_of(EasySsf::Subjects.iss_sub("https://other.local/realms/master",
                                                                                 "alice-sub")))).to eq 0
      expect(terminator.terminate_sessions(subject_of(EasySsf::Subjects.iss_sub(issuer, "alice-sub")))).to eq 3
      expect(remaining_sessions.size).to eq 2
    end
  end

  it "ends nothing while no provider has the issuer of the transmitter" do
    terminator = described_class.new(issuer: "https://unknown.local")

    expect(terminator.terminate_sessions(keycloak_subject("alice-sub", "sid-a1"))).to eq 0
    expect(remaining_sessions.size).to eq 3
  end
end
