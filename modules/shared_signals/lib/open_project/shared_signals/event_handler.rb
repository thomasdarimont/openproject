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
  class EventHandler
    include EasySsf::Handler

    def initialize(configuration)
      @configuration = configuration
    end

    def name
      "openproject_shared_signals"
    end

    def handle(context)
      issuer = context.event_token.issuer
      configuration = configuration_for(issuer)
      return unless configuration

      terminator = SessionTerminator.new(issuer:, provider_resolver: configuration.method(:subject_provider))
      context.event_types.each { |event| handle_event(context, event, configuration, terminator) }
    end

    private

    def configuration_for(issuer)
      receiver = ::SharedSignals::Receiver.find_by(enabled: true, transmitter_issuer: issuer)
      return @configuration unless receiver.nil? && @configuration.transmitter_issuer == issuer

      if receiver
        settings = receiver.settings.deep_stringify_keys
        settings["enabled"] = true
        settings["transmitter_issuer"] = receiver.transmitter_issuer
        return OpenProject::SharedSignals::Configuration.new(Setting.shared_signals,
                                                             ui_settings: settings,
                                                             receivers: [])
      end

      nil
    end

    def handle_event(context, event, configuration, terminator)
      action = configuration.event_policy.action_for(event)
      return if %w[off observe].include?(action)

      subject = context.subject_for(event)
      case action
      when "logout_session"
        target, provider = logout_subject(subject, configuration)
        terminator.terminate_sessions(target, provider:)
      when "logout_user"
        target, provider = logout_subject(subject, configuration)
        terminator.terminate_sessions(target.without_session, provider:)
      when "lock", "unlock", "delete"
        apply_account_action(subject, action, context.event_timestamp(event), configuration, terminator)
      end
    end

    def apply_account_action(subject, action, timestamp, configuration, terminator)
      identity = find_identity(subject, configuration)
      unless identity
        Rails.logger.warn { "[SSF] No uniquely linked user found for account action #{action}" }
        return
      end
      user, provider = identity
      raise ArgumentError, "SSF account event has no timestamp" unless timestamp

      ::User.transaction do
        user = ::User.lock.find(user.id)
        state = ::SharedSignals::AccountState.find_or_initialize_by(user:, auth_provider: provider)
        next if state.last_event_at && timestamp <= state.last_event_at

        perform_account_action(user, provider, state, action, terminator)
        state.last_event_at = timestamp
        state.save!
      end
    end

    def perform_account_action(user, provider, state, action, terminator)
      case action
      when "lock"
        lock_user(user, provider, state, terminator)
      when "unlock"
        unlock_user(user, state)
      when "delete"
        delete_user(user, provider, terminator)
        state.locked_user_updated_at = nil
      end
    end

    def find_identity(subject, configuration)
      identifier = subject.user_identifier
      return if identifier.nil?

      provider = configuration.subject_provider(subject)
      return if provider.nil?

      links = ::UserAuthProviderLink.where(auth_provider: provider)
      links = subject_links(links, identifier, provider, configuration)
      return if links.nil?

      ids = links.distinct.limit(2).pluck(:user_id)
      user = ::User.find_by(id: ids.first) if ids.one?
      [user, provider] if user
    end

    def subject_links(links, identifier, provider, configuration)
      if identifier.iss_sub? && identifier.issuer == provider.issuer
        return if identifier.value.blank?

        links.where(external_id: identifier.value)
      elsif identifier.scim?
        scim_links(links, identifier, configuration)
      end
    end

    def scim_links(links, identifier, configuration)
      scim = EasySsf::Scim::ScimSubject.from_identifier(identifier)
      return unless scim.resource_type == "Users" && scim.external_id.present?

      case configuration.scim_mapping
      when "provider_subject"
        links.where(external_id: scim.external_id)
      when "openproject_user_id"
        links.where(user_id: scim.external_id.to_i) if scim.external_id.match?(/\A[1-9]\d*\z/)
      end
    end

    def lock_user(user, provider, state, terminator)
      return unless user.active?

      update_user!(user, "locked")
      terminator.terminate_sessions(user_subject(user, provider), provider:)
      state.locked_user_updated_at = user.reload.updated_at
    end

    def unlock_user(user, state)
      return unless user.locked? && state.locked_user_updated_at == user.updated_at

      update_user!(user, "active")
      state.locked_user_updated_at = nil
    end

    def delete_user(user, provider, terminator)
      return if user.deleted?

      terminator.terminate_sessions(user_subject(user, provider), provider:)
      result = ::Users::DeleteService.new(user: ::User.system, model: user).call
      raise "SSF user deletion failed: #{result.errors.full_messages.join(', ')}" unless result.success?
    end

    def update_user!(user, status)
      result = ::Users::UpdateService.new(user: ::User.system, model: user).call(status:)
      raise "SSF user update failed: #{result.errors.full_messages.join(', ')}" unless result.success?
    end

    def user_subject(user, provider)
      link = ::UserAuthProviderLink.find_by!(user_id: user.id, auth_provider: provider)
      EasySsf::Subject.from_claims(EasySsf::Subjects.iss_sub(provider.issuer, link.external_id))
    end

    def logout_subject(subject, configuration)
      return [subject, nil] unless subject.user_identifier&.scim?

      identity = find_identity(subject, configuration)
      unless identity
        Rails.logger.warn { "[SSF] No uniquely linked user found for SCIM logout" }
        return [EasySsf::Subject.empty, nil]
      end

      mapped = user_subject(*identity)
      return [mapped, identity.last] unless subject.session

      target = EasySsf::Subject.from_claims(
        EasySsf::Subjects.complex_subject(user: mapped.raw, session: subject.session.claims)
      )
      [target, identity.last]
    end
  end
end
