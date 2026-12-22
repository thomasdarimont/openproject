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

module OpenProject::SharedSignals
  # The EasySsf::SessionTerminator of OpenProject: ends the sessions the subject of a security
  # event names. The receiver calls it for a CAEP +session-revoked+ event (and for what else
  # +session-termination+ of its configuration names), on the thread that handles the SET.
  #
  # A session of the identity provider is known to OpenProject by its +sid+: the OpenID Connect
  # login links it to the OpenProject session (OpenIDConnect::UserSessionLink). A user of the
  # identity provider is known by the +sub+ they logged in with (UserAuthProviderLink).
  #
  # * An event that names a session ends the OpenProject sessions linked to that +sid+.
  # * An event that names only a user (Keycloak: all sessions of the user were revoked) ends
  #   every session of that user.
  #
  # Which of the sessions found the subject really refers to is left to
  # EasySsf.subject_matches?, as in a session store that keeps the claims of the ID token; the
  # queries only narrow down the candidates. Only users who are linked to an OpenID Connect
  # provider with the issuer of the transmitter are considered, whatever the event says.
  #
  # Autologin tokens ("stay logged in") that would bring an ended session back are deleted with
  # it. Ending a session that is already gone ends nothing, so a SET that is delivered twice does
  # no harm.
  class SessionTerminator
    include EasySsf::SessionTerminator

    # A session or user the subject may refer to, with the claims it is compared with.
    Candidate = Struct.new(:id, :claims)
    private_constant :Candidate

    # +issuer+ is the issuer of the transmitter, the OpenID Connect provider the users logged in
    # with.
    def initialize(issuer:, provider: nil, provider_resolver: nil, logger: nil)
      @issuer = issuer
      @provider = provider
      @provider_resolver = provider_resolver
      @logger = logger
    end

    # Ends the sessions of the subject and returns how many.
    def terminate_sessions(subject, issuers = nil, provider: nil)
      scope = provider_scope(subject, provider, issuers)
      return 0 unless scope

      issuer, provider_ids, responsible_issuers = scope
      session_ids = matching(subject, session_candidates(subject, provider_ids, issuer), responsible_issuers)
      # a subject that names a session refers to that session only, whoever its user is
      user_ids = if subject.session.nil?
                   matching(subject, user_candidates(subject, provider_ids, issuer),
                            responsible_issuers)
                 else
                   []
                 end

      ended = end_sessions(session_ids) + end_all_sessions_of(user_ids)
      logger.info { "[SSF] Ended #{ended} session(s) of #{EasySsf.describe_subject(subject)}" }
      ended
    end

    def inspect
      "#<#{self.class.name} issuer=#{@issuer.inspect}>"
    end

    private

    def logger
      @logger || Rails.logger
    end

    def provider_scope(subject, provider, issuers)
      provider ||= @provider
      provider ||= @provider_resolver&.call(subject)
      return if @provider_resolver && provider.nil?

      issuer = provider ? provider.issuer : @issuer
      responsible_issuers = issuers.nil? ? [issuer] : Array(issuers)
      return unless responsible_issuers.include?(issuer)

      ids = provider_ids_of_issuer(issuer, provider)
      [issuer, ids, responsible_issuers] if ids.any?
    end

    # The issuer is one of the options of a provider, and there are only a few providers.
    def provider_ids_of_issuer(issuer, selected_provider)
      providers = ::OpenIDConnect::Provider.where(available: true)
      providers = providers.where(id: selected_provider.id) if selected_provider
      providers.select { |provider| provider.issuer == issuer }.map(&:id)
    end

    def matching(subject, candidates, issuers)
      candidates.select do |candidate|
        EasySsf.subject_matches_within?(subject, candidate.claims, issuers:)
      end.map(&:id).uniq
    end

    # The sessions linked to the session the subject names. A simple opaque identifier does not
    # tell whether it names a session or a user, so it is looked up as both.
    def session_candidates(subject, provider_ids, issuer)
      sids = [subject.session_id, subject.opaque_id].compact
      return [] if sids.empty?

      ::OpenIDConnect::UserSessionLink
        .joins(:session)
        .joins("INNER JOIN user_auth_provider_links ON user_auth_provider_links.user_id = sessions.user_id")
        .where(oidc_session: sids, user_auth_provider_links: { auth_provider_id: provider_ids })
        .pluck("sessions.id", :oidc_session, "user_auth_provider_links.external_id")
        .map { |id, sid, sub| Candidate.new(id, { "iss" => issuer, "sid" => sid, "sub" => sub }) }
    end

    # The users the subject names: by the +sub+ they logged in with, or by their email address.
    def user_candidates(subject, provider_ids, issuer)
      identifiers = user_identifiers(subject)
      subs = subject_subs(subject, identifiers)
      emails = identifiers.select(&:email?).filter_map(&:value).map(&:downcase)
      return [] if subs.empty? && emails.empty?

      links = ::UserAuthProviderLink.joins(:principal).where(auth_provider_id: provider_ids)
      matched_user_candidates(links, subs, emails, issuer)
    end

    def matched_user_candidates(links, subs, emails, issuer)
      links
        .where(external_id: subs)
        .or(links.where("LOWER(users.mail) IN (?)", emails))
        .pluck(:user_id, :external_id, "users.mail")
        .map { |id, sub, mail| Candidate.new(id, { "iss" => issuer, "sub" => sub, "email" => mail }) }
    end

    def subject_subs(subject, identifiers)
      subs = identifiers.select { |identifier| identifier.iss_sub? || identifier.opaque? }.filter_map(&:value)
      subs << subject.opaque_id unless subject.opaque_id.nil?
      subs
    end

    # The identifier of the user, and the identifiers of an +aliases+ identifier.
    def user_identifiers(subject)
      identifier = subject.user_identifier
      return [] if identifier.nil?

      [identifier, *identifier.aliases]
    end

    def end_sessions(session_ids)
      return 0 if session_ids.empty?

      token_ids = ::Sessions::AutologinSessionLink.where(session_id: session_ids).pluck(:token_id)
      # destroying an autologin token deletes the sessions that were started with it
      ::Token::AutoLogin.where(id: token_ids).destroy_all
      ::Sessions::UserSession.where(id: session_ids).delete_all
      session_ids.size
    end

    def end_all_sessions_of(user_ids)
      return 0 if user_ids.empty?

      # the links of the tokens to their sessions go with them (foreign key)
      ::Token::AutoLogin.where(user_id: user_ids).delete_all
      ::Sessions::UserSession.where(user_id: user_ids).delete_all
    end
  end
end
