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

namespace :ssf do
  desc "Register the SSF stream of OpenProject at the transmitter now"
  task register: :environment do
    abort "The SSF receiver is switched off, set OPENPROJECT_SSF_ENABLED=true" unless OpenProject::SharedSignals.enabled?

    streams = OpenProject::SharedSignals.registry.register_streams!
    puts "No stream to register: stream.management is not 'receiver' and no stream.id is set" if streams.empty?
    streams.each do |stream|
      puts "Stream:    #{stream.stream_id}"
      puts "Issuer:    #{stream.issuer}"
      puts "Audience:  #{Array(stream.audience).join(', ')}"
      puts "Delivery:  #{stream.delivery_endpoint_url}"
      puts "Events:    #{stream.events_delivered.map { |event| EasySsf::EventTypes.alias_of(event) }.join(', ')}"
    end
  end

  desc "Show how the SSF receiver is configured (without its secrets)"
  task status: :environment do
    configuration = OpenProject::SharedSignals::Configuration.current
    puts "Enabled:   #{configuration.enabled?}"
    next unless configuration.enabled?

    puts "Credentials: #{configuration.credentials_mode}"
    if configuration.credentials_mode == "provider"
      puts "Provider:  #{configuration.provider.slug} (#{configuration.provider.display_name})"
    end
    puts "Issuer:    #{configuration.transmitter_issuer}"
    puts "Push URL:  #{configuration.push_url}"
    puts "Receiver:  #{configuration.receiver_config.inspect}"
  end
end
