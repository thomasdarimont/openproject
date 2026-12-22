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

require "open_project/plugins"

module OpenProject::SharedSignals
  class Engine < ::Rails::Engine
    engine_name :openproject_shared_signals

    include OpenProject::Plugins::ActsAsOpEngine

    register "openproject-shared_signals",
             author_url: "https://www.openproject.org",
             bundled: true do
      menu :admin_menu,
           :plugin_shared_signals,
           :admin_settings_authentication_ssf_path,
           parent: :authentication,
           after: :plugin_openid_connect,
           caption: ->(*) { I18n.t("shared_signals.title") },
           enterprise_feature: "sso_auth_providers"
    end

    initializer "shared_signals.configuration" do
      ::Settings::Definition.add :shared_signals,
                                 description: "Receive security events (OpenID Shared Signals Framework) from the " \
                                              "OpenID Connect provider and end the sessions it revoked",
                                 env_alias: "OPENPROJECT_SSF",
                                 writable: false,
                                 default: {},
                                 format: :hash
      ::Settings::Definition.add :shared_signals_ui,
                                 description: "Administrator-configured Shared Signals receiver settings",
                                 default: {},
                                 format: :hash
    end

    # The stream is registered by the background worker, not by the web processes: no thread has
    # to survive the fork of the web workers, and a stream that was deleted or changed at the
    # transmitter is brought back in line.
    add_cron_jobs do
      {
        "SharedSignals::RegisterStreamJob": {
          cron: "*/10 * * * *",
          class: ::SharedSignals::RegisterStreamJob.name
        }
      }
    end

    # Registers the stream right after a deployment instead of with the next run of the cron job.
    config.after_initialize do
      next unless defined?(Rails::Server)

      ::SharedSignals::RegisterStreamJob.perform_later if OpenProject::SharedSignals.enabled?
    rescue StandardError => e
      Rails.logger.warn { "[SSF] Could not schedule the registration of the stream: #{e.class}: #{e.message}" }
    end
  end
end
