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

module SharedSignals
  # Registers the stream of OpenProject at the SSF transmitter: finds it, brings it in line with
  # the configuration (push endpoint, events) or creates it. Runs after a deployment and every
  # few minutes, so that the transmitter coming up later, a changed configuration or a stream
  # that was deleted at the transmitter are caught up with.
  class RegisterStreamJob < ApplicationJob
    def perform
      return unless OpenProject::SharedSignals.enabled?

      OpenProject::SharedSignals.registry.register_streams!.each do |stream|
        Rails.logger.info do
          "[SSF] Stream #{stream.stream_id} at #{stream.issuer} delivers " \
            "#{stream.events_delivered.map { |event| EasySsf::EventTypes.alias_of(event) }.join(', ')} " \
            "to #{stream.delivery_endpoint_url}"
        end
      end
    rescue OpenProject::SharedSignals::Configuration::Error, EasySsf::Error => e
      # the next run tries again; a job that fails every few minutes helps nobody
      Rails.logger.error { "[SSF] Could not register the stream at the transmitter: #{e.class}: #{e.message}" }
    end
  end
end
