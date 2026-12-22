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
  class EventPolicy
    ACTIONS = %w[off observe logout_session logout_user lock unlock delete].freeze
    COMMON_ACTIONS = %w[off observe].freeze
    SESSION_ACTIONS = (COMMON_ACTIONS + %w[logout_session logout_user]).freeze
    ACCOUNT_ACTIONS = (COMMON_ACTIONS + %w[logout_session logout_user lock unlock delete]).freeze
    LOCK_ACTIONS = (COMMON_ACTIONS + %w[lock logout_session logout_user]).freeze

    EVENT_ACTIONS = {
      "CaepSessionRevoked" => SESSION_ACTIONS,
      "CaepSessionEstablished" => SESSION_ACTIONS,
      "CaepSessionPresented" => SESSION_ACTIONS,
      "RiscSessionsRevoked" => SESSION_ACTIONS,
      "CaepTokenClaimsChange" => (COMMON_ACTIONS + %w[logout_session]).freeze,
      "CaepCredentialChange" => LOCK_ACTIONS,
      "CaepAssuranceLevelChange" => LOCK_ACTIONS,
      "CaepDeviceComplianceChange" => LOCK_ACTIONS,
      "CaepRiskLevelChange" => LOCK_ACTIONS,
      "RiscAccountCredentialChangeRequired" => LOCK_ACTIONS,
      "RiscAccountDisabled" => (COMMON_ACTIONS + %w[lock logout_session logout_user]).freeze,
      "RiscAccountEnabled" => (COMMON_ACTIONS + %w[unlock]).freeze,
      "RiscAccountPurged" => (COMMON_ACTIONS + %w[delete logout_user]).freeze,
      "RiscIdentifierChanged" => COMMON_ACTIONS,
      "RiscIdentifierRecycled" => COMMON_ACTIONS,
      "RiscCredentialCompromise" => LOCK_ACTIONS,
      "RiscOptIn" => COMMON_ACTIONS,
      "RiscOptOutInitiated" => COMMON_ACTIONS,
      "RiscOptOutCancelled" => COMMON_ACTIONS,
      "RiscOptOutEffective" => COMMON_ACTIONS,
      "RiscRecoveryActivated" => COMMON_ACTIONS,
      "RiscRecoveryInformationChanged" => COMMON_ACTIONS,
      "ScimProvCreateNotice" => COMMON_ACTIONS,
      "ScimProvCreateFull" => COMMON_ACTIONS,
      "ScimProvPatchNotice" => COMMON_ACTIONS,
      "ScimProvPatchFull" => COMMON_ACTIONS,
      "ScimProvPutNotice" => COMMON_ACTIONS,
      "ScimProvPutFull" => COMMON_ACTIONS,
      "ScimProvDelete" => (COMMON_ACTIONS + %w[logout_user lock delete]).freeze,
      "ScimProvActivate" => (COMMON_ACTIONS + %w[unlock logout_session logout_user]).freeze,
      "ScimProvDeactivate" => (COMMON_ACTIONS + %w[logout_user lock]).freeze,
      "ScimFeedAdd" => COMMON_ACTIONS,
      "ScimFeedRemove" => COMMON_ACTIONS,
      "ScimMiscAsyncResponse" => COMMON_ACTIONS
    }.freeze

    DEFAULT_ACTIONS = { "CaepSessionRevoked" => "logout_session" }.freeze
    SCIM_MAPPINGS = %w[none provider_subject openproject_user_id].freeze

    def self.event_types
      EasySsf::EventTypes.aliases.filter_map do |name, uri|
        name if uri.start_with?(EasySsf::EventTypes::CAEP_NAMESPACE,
                                EasySsf::EventTypes::RISC_NAMESPACE,
                                EasySsf::EventTypes::SCIM_NAMESPACE)
      end
    end

    def self.actions_for(event)
      EVENT_ACTIONS.fetch(event, COMMON_ACTIONS)
    end

    def self.valid?(actions, scim_mapping)
      actions.is_a?(Hash) &&
        actions.all? do |event, action|
          event_types.include?(event) && actions_for(event).include?(action)
        end &&
        SCIM_MAPPINGS.include?(scim_mapping)
    end

    def initialize(actions)
      @actions = actions
    end

    def requested_events
      @actions.filter_map { |event, action| event unless action == "off" }
    end

    def action_for(event)
      @actions.fetch(EasySsf::EventTypes.alias_of(event), "off")
    end
  end
end
