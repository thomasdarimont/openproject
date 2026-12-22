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

require "digest"
require "json"

module OpenProject::SharedSignals
  # The +shared_signals+ setting (+OPENPROJECT_SSF_*+) turned into the configuration of the
  # easyssf receiver.
  #
  # +enabled+::     switches the receiver on.
  # +provider+::    the slug of the OpenID Connect provider used for the default credentials; may
  #                 be left out while there is only one.
  # +push_url+::    how the transmitter reaches the push endpoint; the URL of OpenProject by
  #                 default.
  # +push_secret+:: what the transmitter sends as bearer token with every SET; derived from the
  #                 secret key base by default, so that every process agrees on it.
  # +receiver+::    settings of +easyssf.receiver+ that are merged over the ones derived here.
  class Configuration
    # A configuration the receiver cannot be built from.
    class Error < StandardError; end

    DEFAULT_EVENTS = %w[CaepSessionRevoked].freeze
    # The client scopes Keycloak asks of a receiver that manages its stream.
    DEFAULT_SCOPES = %w[ssf.read ssf.manage].freeze
    # Sections of the receiver configuration whose keys are names, not settings.
    FREE_FORM_SECTIONS = %w[headers additional-parameters event-aliases transmitters].freeze
    AUTHORIZATION_MODES = %w[generated custom none].freeze

    # The configuration as it is set right now.
    def self.current
      new(Setting.shared_signals,
          ui_settings: Setting.shared_signals_ui,
          receivers: ::SharedSignals::Receiver.where(enabled: true).order(:name))
    end

    def self.encrypt_authorization_header(header)
      authorization_encryptor.encrypt_and_sign(header)
    end

    def self.decrypt_authorization_header(ciphertext)
      authorization_encryptor.decrypt_and_verify(ciphertext)
    rescue ActiveSupport::MessageEncryptor::InvalidMessage
      raise Error, "The Shared Signals authorization header could not be decrypted"
    end

    def self.encrypt_client_secret(secret)
      client_secret_encryptor.encrypt_and_sign(secret)
    end

    def self.decrypt_client_secret(ciphertext)
      client_secret_encryptor.decrypt_and_verify(ciphertext)
    rescue ActiveSupport::MessageEncryptor::InvalidMessage
      raise Error, "The Shared Signals client secret could not be decrypted"
    end

    def self.authorization_encryptor
      encryptor("openproject shared signals authorization header")
    end

    def self.client_secret_encryptor
      encryptor("openproject shared signals client secret")
    end

    def self.encryptor(purpose)
      key = Rails.application.key_generator.generate_key(purpose, 32)
      ActiveSupport::MessageEncryptor.new(key, cipher: "aes-256-gcm", serializer: ActiveSupport::MessageEncryptor::NullSerializer)
    end
    private_class_method :authorization_encryptor, :client_secret_encryptor, :encryptor

    def initialize(settings, ui_settings: {}, receivers: [])
      @settings = (settings.is_a?(Hash) ? settings : {}).deep_stringify_keys
      @ui_settings = (ui_settings.is_a?(Hash) ? ui_settings : {}).deep_stringify_keys
      @receivers = receivers.respond_to?(:to_a) ? receivers.to_a : Array(receivers)
      @settings = @settings.merge(@ui_settings.slice("enabled", "provider", "push_url"))
      @settings["enabled"] = true if @receivers.any?
    end

    def enabled?
      ActiveModel::Type::Boolean.new.cast(@settings["enabled"]) == true
    end

    # The OpenID Connect provider supplying credentials.
    def provider
      @provider ||= find_provider
    end

    def provider_slug
      @settings["provider"]
    end

    def credentials_mode
      @ui_settings.fetch("credentials_mode", "provider")
    end

    def fallback_provider
      slug = if @ui_settings.key?("fallback_provider")
               @ui_settings["fallback_provider"].presence
             else
               provider_slug.presence || provider.slug
             end
      return if slug.blank?

      find_provider_by_slug(::OpenIDConnect::Provider.where(available: true), slug)
    end

    def subject_provider(subject)
      if subject.issuer.blank?
        fallback = fallback_provider
        Rails.logger.warn { "[SSF] No fallback login provider is configured for an issuer-less subject" } unless fallback
        return fallback
      end

      providers = ::OpenIDConnect::Provider.where(available: true).select { |candidate| candidate.issuer == subject.issuer }
      if providers.size != 1
        Rails.logger.warn { "[SSF] Expected exactly one login provider for subject issuer #{subject.issuer.inspect}" }
        return
      end
      providers.first
    end

    # The issuer of the SETs, independently of the subject issuer.
    def transmitter_issuer
      receiver_settings["transmitter-issuer"]
    end

    # How the transmitter reaches the push endpoint.
    def push_url
      @settings["push_url"].presence ||
        "#{Setting.protocol}://#{Setting.host_name}#{OpenProject::Configuration['rails_relative_url_root']}#{push_path}"
    end

    def push_path
      alias_name = @ui_settings["alias"].presence || @ui_settings["name"].presence
      alias_name ? "#{PUSH_PATH}/#{alias_name.to_s.parameterize}" : PUSH_PATH
    end

    # The settings for EasySsf::ReceiverConfig.from_hash.
    def receiver_settings
      @receiver_settings ||= if @receivers.any?
                               assembled = receiver_settings_for(@receivers.first)
                               remaining = @receivers.drop(1)
                               assembled["transmitters"] = remaining.to_h do |receiver|
                                 [receiver.name.parameterize.presence || "receiver-#{receiver.id}",
                                  transmitter_settings_for(receiver)]
                               end
                               assembled
                             else
                               derived = derived_settings
                               settings = derived.deep_merge(overrides)
                               apply_provider_override(settings, derived)
                               apply_push_overrides(settings)
                               apply_event_override(settings)
                               settings
                             end
    end

    def event_policy
      EventPolicy.new(@ui_settings.fetch("event_actions", EventPolicy::DEFAULT_ACTIONS))
    end

    def managed_actions?
      @ui_settings.key?("event_actions")
    end

    def scim_mapping
      @ui_settings.fetch("scim_mapping", "none")
    end

    def manages_push_authorization?
      @ui_settings.key?("authorization_mode")
    end

    def receiver_config
      EasySsf::ReceiverConfig.from_hash(receiver_settings)
    end

    # Changes whenever a receiver built from this configuration would differ.
    def fingerprint
      Digest::SHA256.hexdigest(JSON.generate([receiver_settings, @ui_settings]))
    end

    def inspect
      "#<#{self.class.name} enabled=#{enabled?} provider=#{@settings['provider'].inspect}>"
    end

    private

    def receiver_settings_for(receiver)
      ui_settings = receiver.settings.deep_stringify_keys
      ui_settings["alias"] = receiver.name
      ui_settings["enabled"] = receiver.enabled
      ui_settings["transmitter_issuer"] = receiver.transmitter_issuer
      config = self.class.new(Setting.shared_signals, ui_settings:, receivers: [])
      config.receiver_settings
    end

    def transmitter_settings_for(receiver)
      settings = receiver_settings_for(receiver)
      settings.slice("transmitter-issuer", "subject-issuers", "oauth2", "stream", "push", "set-validation")
    end

    def apply_provider_override(settings, derived)
      return unless @ui_settings.key?("provider") || @ui_settings.key?("oauth_issuer")

      settings.deep_merge!("oauth2" => derived["oauth2"].slice("token-uri", "client-id", "client-secret"))
      settings["transmitter-issuer"] = derived["transmitter-issuer"]
    end

    def apply_push_overrides(settings)
      settings.deep_merge!("push" => { "delivery-endpoint-url" => push_url }) if @ui_settings.key?("push_url")
      if @ui_settings.key?("delivery_method")
        raise Error, "Only push delivery is supported" unless @ui_settings["delivery_method"] == "push"

        settings["delivery-method"] = "push"
      end
      settings.deep_merge!("push" => { "expected-auth-header" => push_authorization_header }) if manages_push_authorization?
    end

    def apply_event_override(settings)
      return unless @ui_settings.key?("event_actions")

      settings.deep_merge!("stream" => { "events-requested" => event_policy.requested_events },
                           "session-termination" => { "enabled" => false })
    end

    def push_authorization_header
      case @ui_settings["authorization_mode"]
      when "generated" then "Bearer #{push_secret}"
      when "custom"
        encrypted = @ui_settings["authorization_header_ciphertext"].presence
        raise Error, "The Shared Signals authorization header is missing" unless encrypted

        self.class.decrypt_authorization_header(encrypted)
      when "none" then nil
      else
        raise Error, "The Shared Signals authorization mode is invalid"
      end
    end

    def derived_settings
      {
        "transmitter-issuer" => @ui_settings.fetch("transmitter_issuer") { provider.issuer },
        "subject-issuers" => ::OpenIDConnect::Provider.where(available: true).filter_map(&:issuer).uniq,
        # OpenProject creates its stream at the transmitter and learns the audience of the SETs from it
        "stream" => {
          "management" => "receiver",
          "events-requested" => DEFAULT_EVENTS,
          "description" => "OpenProject #{Setting.host_name}"
        },
        "push" => {
          "endpoint-path" => PUSH_PATH,
          "delivery-endpoint-url" => push_url,
          "expected-auth-header" => "Bearer #{push_secret}"
        },
        "oauth2" => oauth_settings,
        # The revocation store of the receiver is for access tokens and lives in the memory of one
        # process. OpenProject sessions are rows of the database: the SessionTerminator ends them.
        "revocation" => { "enabled" => false }
      }
    end

    def oauth_settings
      return legacy_oauth_settings unless @ui_settings.key?("oauth_issuer")

      client_id, client_secret = if @ui_settings["credentials_mode"] == "custom"
                                   ciphertext = @ui_settings["client_secret_ciphertext"].presence
                                   raise Error, "The Shared Signals client secret is missing" unless ciphertext

                                   [@ui_settings["client_id"],
                                    self.class.decrypt_client_secret(ciphertext)]
                                 else
                                   [provider.client_id, provider.client_secret]
                                 end
      { "token-uri" => @ui_settings["oauth_token_endpoint"], "client-id" => client_id,
        "client-secret" => client_secret, "scopes" => DEFAULT_SCOPES }
    end

    def legacy_oauth_settings
      { "token-uri" => provider.token_endpoint, "client-id" => provider.client_id,
        "client-secret" => provider.client_secret, "scopes" => DEFAULT_SCOPES }
    end

    def overrides
      normalize(@settings["receiver"])
    end

    # The receiver accepts its keys in kebab-case and in snake_case (which is what an environment
    # variable can spell). To merge them over the derived settings, there has to be one spelling.
    def normalize(value)
      return {} unless value.is_a?(Hash)

      value.to_h do |key, nested|
        key = key.to_s.tr("_", "-")
        nested = normalize(nested) if nested.is_a?(Hash) && FREE_FORM_SECTIONS.exclude?(key)
        [key, nested]
      end
    end

    def push_secret
      @settings["push_secret"].presence&.to_s ||
        Rails.application.key_generator.generate_key("openproject shared signals push endpoint", 32).unpack1("H*")
    end

    def find_provider
      providers = ::OpenIDConnect::Provider.where(available: true)
      slug = @settings["provider"].presence
      return find_provider_by_slug(providers, slug.to_s) if slug

      found = providers.order(:id).limit(2).to_a
      raise Error, "there is no OpenID Connect provider supplying SSF credentials" if found.empty?
      if found.size > 1
        raise Error, "there are several OpenID Connect providers, choose one with OPENPROJECT_SSF_PROVIDER"
      end

      found.first
    end

    def find_provider_by_slug(providers, slug)
      providers.find_by(slug:) ||
        raise(Error, "there is no available OpenID Connect provider with the slug #{slug.inspect}")
    end
  end
end
