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

module Admin::Settings
  class SharedSignalsController < ::ApplicationController
    layout "admin"
    menu_item :plugin_shared_signals

    before_action :require_admin
    before_action :require_sso_feature

    def index
      @receivers = ::SharedSignals::Receiver.order(:name)
      @providers = OpenIDConnect::Provider.where(available: true).order(:display_name)
      @stream_statuses = @receivers.to_h do |receiver|
        status = begin
          OpenProject::SharedSignals.registry.stream_status!(receiver.transmitter_issuer)&.status
        rescue EasySsf::Error
          "unknown"
        end
        [receiver.id, status || "not_registered"]
      end
    end

    def show
      redirect_to admin_settings_authentication_ssf_path
    end

    def new
      @receiver = ::SharedSignals::Receiver.new(enabled: true)
      @settings = {}
      @providers = OpenIDConnect::Provider.where(available: true).order(:display_name)
      @configuration = OpenProject::SharedSignals::Configuration.current
      @legacy_provider = @providers.first if @providers.one?
    end

    def edit
      @receiver = find_receiver
      @stream_status = begin
        OpenProject::SharedSignals.registry.stream_status!(@receiver.transmitter_issuer)&.status
      rescue EasySsf::Error
        "unknown"
      end
      @stream_status ||= "not_registered"
      @settings = @receiver.settings.deep_stringify_keys
      @providers = OpenIDConnect::Provider.where(available: true).order(:display_name)
      @configuration = OpenProject::SharedSignals::Configuration.current
      @legacy_provider = @providers.find { |provider| provider.slug == @settings["provider"] }
    end

    def create
      @receiver = ::SharedSignals::Receiver.new
      save_receiver
    end

    def update
      if params[:id]
        @receiver = find_receiver
        save_receiver
      else
        update_settings
        redirect_to admin_settings_authentication_ssf_path
      end
    rescue OpenProject::SharedSignals::Configuration::Error, EasySsf::ConfigurationError => e
      flash[:error] = e.message
      redirect_to admin_settings_authentication_ssf_path
    end

    def destroy
      receiver = find_receiver
      OpenProject::SharedSignals.registry.delete_stream!(receiver.transmitter_issuer)
      receiver.destroy!
      flash[:notice] = I18n.t(:notice_successful_delete)
      redirect_to admin_settings_authentication_ssf_path
    end

    def update_stream_status
      receiver = find_receiver
      status = params[:status]
      unless EasySsf::StreamStatusValue.constants(false).map do |name|
        EasySsf::StreamStatusValue.const_get(name)
      end.include?(status)
        raise OpenProject::SharedSignals::Configuration::Error, I18n.t("shared_signals.invalid_stream_status")
      end

      OpenProject::SharedSignals.registry.update_stream_status!(receiver.transmitter_issuer, status, reason: nil)
      flash[:notice] = I18n.t("shared_signals.stream_status_updated", status:)
      redirect_to edit_admin_settings_authentication_ssf_path(receiver)
    rescue EasySsf::Error, OpenProject::SharedSignals::Configuration::Error => e
      flash[:error] = e.message
      redirect_to edit_admin_settings_authentication_ssf_path(receiver)
    end

    def verify_stream
      receiver = find_receiver
      OpenProject::SharedSignals.registry.request_stream_verification!(receiver.transmitter_issuer)
      flash[:notice] = I18n.t("shared_signals.stream_verification_requested")
      redirect_to edit_admin_settings_authentication_ssf_path(receiver)
    rescue EasySsf::Error, OpenProject::SharedSignals::Configuration::Error => e
      flash[:error] = e.message
      redirect_to edit_admin_settings_authentication_ssf_path(receiver)
    end

    def delete_stream
      receiver = find_receiver
      deleted = OpenProject::SharedSignals.registry.delete_stream!(receiver.transmitter_issuer)
      flash[deleted ? :notice : :error] = deleted ? I18n.t("shared_signals.stream_deleted") : I18n.t("shared_signals.no_stream")
      redirect_to edit_admin_settings_authentication_ssf_path(receiver)
    rescue EasySsf::Error => e
      flash[:error] = e.message
      redirect_to edit_admin_settings_authentication_ssf_path(receiver)
    end

    def register
      count = register_stream
      flash[:notice] = I18n.t("shared_signals.registered", count:)
      redirect_to admin_settings_authentication_ssf_path
    rescue OpenProject::SharedSignals::Configuration::Error, EasySsf::Error => e
      flash[:error] = e.message
      redirect_to admin_settings_authentication_ssf_path
    end

    private

    def find_receiver
      ::SharedSignals::Receiver.find(params[:id])
    end

    def save_receiver
      settings = settings_params
      previous = @receiver.persisted? ? @receiver.settings.deep_stringify_keys : {}
      settings["enabled"] = settings.fetch("enabled", @receiver.enabled.to_s)

      validate_event_actions(settings)
      prepare_authorization(settings, previous)
      prepare_delivery(settings, previous)
      prepare_oauth(settings, previous) if settings.key?("oauth_issuer")

      alias_name = settings.delete("name").presence || @receiver.name
      settings["alias"] = alias_name.to_s.parameterize
      @receiver.assign_attributes(
        name: alias_name.to_s.parameterize,
        enabled: ActiveModel::Type::Boolean.new.cast(settings["enabled"]),
        transmitter_issuer: settings["transmitter_issuer"],
        settings:
      )

      if @receiver.enabled?
        ui_settings = settings.merge("enabled" => true, "transmitter_issuer" => @receiver.transmitter_issuer)
        OpenProject::SharedSignals::Configuration.new(Setting.shared_signals, ui_settings:,
                                                                              receivers: []).receiver_config.validate
      end

      unless @receiver.valid?
        flash[:error] = @receiver.errors.full_messages.join(", ")
        return render_receiver_form
      end

      if @receiver.save
        flash[:notice] = I18n.t(:notice_successful_update)
        redirect_to admin_settings_authentication_ssf_path
      else
        flash[:error] = @receiver.errors.full_messages.join(", ")
        render_receiver_form
      end
    rescue OpenProject::SharedSignals::Configuration::Error, EasySsf::ConfigurationError => e
      flash[:error] = e.message
      render_receiver_form
    end

    def render_receiver_form
      @settings = params[:ssf]&.to_unsafe_h&.deep_stringify_keys || @receiver.settings.deep_stringify_keys
      @providers = OpenIDConnect::Provider.where(available: true).order(:display_name)
      @configuration = OpenProject::SharedSignals::Configuration.current
      @legacy_provider = @providers.find { |provider| provider.slug == @settings["provider"] }
      render @receiver.persisted? ? :edit : :new
    end

    def update_settings
      settings = settings_params
      prepare_authorization(settings)
      prepare_delivery(settings)
      validate_event_actions(settings)
      prepare_oauth(settings) if settings.key?("oauth_issuer")
      config = OpenProject::SharedSignals::Configuration.new(Setting.shared_signals, ui_settings: settings)
      if config.enabled?
        config.fallback_provider if settings.key?("fallback_provider")
        config.receiver_config.validate
      end
      save_settings(settings, config)
    end

    def settings_params
      settings = params.expect(ssf: [:name, :enabled, :provider, :push_url, :scim_mapping, :delivery_method,
                                     :authorization_mode, :authorization_secret, :transmitter_issuer, :oauth_issuer,
                                     :credentials_mode, :client_id, :client_secret, :fallback_provider, { event_actions: {} }])
                       .to_h.deep_stringify_keys
      settings["event_actions"] ||= {}
      settings
    end

    def prepare_oauth(settings, previous = nil)
      mode = settings["credentials_mode"]
      unless %w[provider custom].include?(mode)
        raise OpenProject::SharedSignals::Configuration::Error, I18n.t("shared_signals.invalid_settings")
      end

      prepare_client_secret(settings, previous)
      return unless ActiveModel::Type::Boolean.new.cast(settings["enabled"])

      validate_oauth_settings(settings)
      settings["oauth_token_endpoint"] = discover_token_endpoint(settings["oauth_issuer"])
    end

    def discover_token_endpoint(issuer)
      allow_insecure = Setting.shared_signals.deep_stringify_keys.dig("receiver", "allow_insecure_http")
      OpenProject::SharedSignals::OidcDiscovery.token_endpoint(
        issuer, allow_insecure_http: ActiveModel::Type::Boolean.new.cast(allow_insecure)
      )
    end

    def prepare_client_secret(settings, previous = nil)
      secret = settings.delete("client_secret")
      return unless settings["credentials_mode"] == "custom"

      previous ||= Setting.shared_signals_ui.deep_stringify_keys
      ciphertext = if secret.present?
                     OpenProject::SharedSignals::Configuration.encrypt_client_secret(secret)
                   elsif previous["credentials_mode"] == "custom"
                     previous["client_secret_ciphertext"]
                   end
      settings["client_secret_ciphertext"] = ciphertext if ciphertext.present?
    end

    def validate_oauth_settings(settings)
      if settings["transmitter_issuer"].blank? || settings["oauth_issuer"].blank? ||
         (settings["credentials_mode"] == "custom" && (settings["client_id"].blank? ||
                                                       settings["client_secret_ciphertext"].blank?))
        raise OpenProject::SharedSignals::Configuration::Error, I18n.t("shared_signals.oauth_settings_required")
      end
    end

    def prepare_delivery(settings, previous = nil)
      previous ||= Setting.shared_signals_ui.deep_stringify_keys
      previous_method = previous["delivery_method"]
      settings["delivery_method"] ||= previous_method if previous_method.present?
      if settings["delivery_method"].present? && settings["delivery_method"] != "push"
        raise OpenProject::SharedSignals::Configuration::Error, I18n.t("shared_signals.poll_unavailable")
      end
    end

    def validate_event_actions(settings)
      unless OpenProject::SharedSignals::EventPolicy.valid?(settings["event_actions"], settings["scim_mapping"])
        raise OpenProject::SharedSignals::Configuration::Error, I18n.t("shared_signals.invalid_settings")
      end
    end

    def prepare_authorization(settings, previous = nil)
      previous ||= Setting.shared_signals_ui.deep_stringify_keys
      mode = settings["authorization_mode"] || previous["authorization_mode"]
      secret = settings.delete("authorization_secret")
      return if mode.nil?

      settings["authorization_mode"] = mode
      validate_authorization_mode(mode)
      return unless mode == "custom"

      ciphertext = authorization_ciphertext(secret, previous)
      if ciphertext.blank?
        raise OpenProject::SharedSignals::Configuration::Error, I18n.t("shared_signals.authorization_header_required")
      end

      settings["authorization_header_ciphertext"] = ciphertext
    end

    def validate_authorization_mode(mode)
      unless OpenProject::SharedSignals::Configuration::AUTHORIZATION_MODES.include?(mode)
        raise OpenProject::SharedSignals::Configuration::Error, I18n.t("shared_signals.invalid_settings")
      end
    end

    def authorization_ciphertext(secret, previous)
      if secret.to_s.empty?
        return previous["authorization_header_ciphertext"] if previous["authorization_mode"] == "custom"

        return nil
      end
      unless secret.length <= 4096 && secret.match?(/\A[\x20-\x7e]+\z/) && secret == secret.strip
        raise OpenProject::SharedSignals::Configuration::Error, I18n.t("shared_signals.invalid_authorization_header")
      end

      OpenProject::SharedSignals::Configuration.encrypt_authorization_header(secret)
    end

    def save_settings(settings, config)
      result = ::Settings::UpdateService.new(user: current_user).call(shared_signals_ui: settings)
      if result.success?
        ::SharedSignals::RegisterStreamJob.perform_later if config.enabled?
        flash[:notice] = I18n.t(:notice_successful_update)
      else
        flash[:error] = result.message || I18n.t(:notice_internal_server_error)
      end
    end

    def register_stream
      raise OpenProject::SharedSignals::Configuration::Error, I18n.t("shared_signals.disabled") unless
        OpenProject::SharedSignals.enabled?

      streams = OpenProject::SharedSignals.registry.register_streams!
      raise OpenProject::SharedSignals::Configuration::Error, I18n.t("shared_signals.no_stream") if streams.empty?

      streams.size
    end

    def require_sso_feature
      render_403 unless EnterpriseToken.allows_to?(:sso_auth_providers)
    end
  end
end
