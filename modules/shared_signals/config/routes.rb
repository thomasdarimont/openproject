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

Rails.application.routes.draw do
  get "/admin/settings/authentication/ssf", to: "admin/settings/shared_signals#index",
                                            as: :admin_settings_authentication_ssf
  get "/admin/settings/authentication/ssf/new", to: "admin/settings/shared_signals#new",
                                                as: :new_admin_settings_authentication_ssf
  post "/admin/settings/authentication/ssf", to: "admin/settings/shared_signals#create",
                                             as: :create_admin_settings_authentication_ssf
  get "/admin/settings/authentication/ssf/:id/edit", to: "admin/settings/shared_signals#edit",
                                                     as: :edit_admin_settings_authentication_ssf
  patch "/admin/settings/authentication/ssf/:id", to: "admin/settings/shared_signals#update",
                                                  as: :admin_settings_authentication_ssf_receiver
  delete "/admin/settings/authentication/ssf/:id", to: "admin/settings/shared_signals#destroy"
  post "/admin/settings/authentication/ssf/:id/register", to: "admin/settings/shared_signals#register",
                                                          as: :register_admin_settings_authentication_ssf_receiver
  post "/admin/settings/authentication/ssf/:id/delete-stream", to: "admin/settings/shared_signals#delete_stream",
                                                               as: :delete_stream_admin_settings_authentication_ssf_receiver
  post "/admin/settings/authentication/ssf/:id/stream-status", to: "admin/settings/shared_signals#update_stream_status",
                                                               as: :stream_status_admin_settings_authentication_ssf_receiver
  post "/admin/settings/authentication/ssf/:id/verify-stream", to: "admin/settings/shared_signals#verify_stream",
                                                               as: :verify_stream_admin_settings_authentication_ssf_receiver
  post "/admin/settings/authentication/ssf/register", to: "admin/settings/shared_signals#register",
                                                      as: :register_admin_settings_authentication_ssf
  patch "/admin/settings/authentication/ssf", to: "admin/settings/shared_signals#update"
  # The SSF push endpoint (RFC 8935). A mounted Rack application is outside the controllers:
  # neither the login nor the CSRF protection applies. The transmitter authenticates with its
  # Authorization header and every SET with its signature.
  mount OpenProject::SharedSignals::PushApp.new, at: OpenProject::SharedSignals::PUSH_PATH, as: :ssf_push
end
