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

require "easy_ssf/receiver"
require "easy_ssf/rack"
require "open_project/shared_signals/engine"

module OpenProject
  # Makes OpenProject a receiver of the OpenID Shared Signals Framework (SSF): the identity
  # provider users log in with (Keycloak as OpenID Provider and SSF transmitter) pushes a CAEP
  # +session-revoked+ event when it ends a session, and the OpenProject sessions that came from
  # that session are deleted.
  #
  # The receiver is easyssf-receiver; this module configures it from the OpenID Connect provider
  # (Configuration), holds one per process (ReceiverRegistry), mounts its push endpoint
  # (PushApp) and is its session terminator (SessionTerminator).
  module SharedSignals
    # Where the transmitter delivers the SETs, relative to the root of OpenProject.
    PUSH_PATH = "/auth/ssf/push"

    class << self
      # The ReceiverRegistry of this process.
      def registry
        @registry ||= ReceiverRegistry.new
      end

      # Whether the receiver is switched on (+OPENPROJECT_SSF_ENABLED+).
      def enabled?
        Configuration.current.enabled?
      end
    end
  end
end
