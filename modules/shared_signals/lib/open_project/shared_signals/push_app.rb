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
  # The push endpoint (RFC 8935) as a Rack application: hands the request to the push endpoint of
  # the receiver of this process. 404 while the receiver is switched off, 503 while it cannot be
  # built, so that the transmitter keeps the SET and delivers it again.
  class PushApp
    def initialize(registry: nil)
      @registry = registry
    end

    def call(env)
      registry = @registry || OpenProject::SharedSignals.registry
      app = registry.push_app
      return respond(404, "Not found") if app.nil?

      registry.ensure_streams_known
      app.call(env)
    rescue Configuration::Error, EasySsf::ConfigurationError => e
      Rails.logger.error { "[SSF] The receiver is not configured: #{e.message}" }
      respond(503, "The SSF receiver is not configured", "retry-after" => "60")
    end

    private

    def respond(status, message, headers = {})
      body = "#{message}\n"
      [status, headers.merge("content-type" => "text/plain", "content-length" => body.bytesize.to_s), [body]]
    end
  end
end
