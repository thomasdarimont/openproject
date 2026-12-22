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
  # The EasySsf::Receiver of this process.
  #
  # It is built when it is first asked for, and again when the configuration it was built from
  # changed (the client secret of the provider, say) or the process was forked. It is never
  # started: OpenProject runs several web workers and a background worker, so nothing here
  # depends on a thread of the receiver. The stream is registered on the thread of the caller
  # instead, by the SharedSignals::RegisterStreamJob and by the first SET that reaches a process.
  class ReceiverRegistry
    # How long a process waits after a failed registration before it asks the transmitter again.
    REGISTRATION_RETRY_INTERVAL = 15

    Entry = Struct.new(:pid, :fingerprint, :receiver, :push_app, :configuration)
    private_constant :Entry

    # +configuration+ returns the Configuration, +http_client+ is the Faraday::Connection of the
    # receiver (its own by default) and +logger+ where it logs.
    def initialize(configuration: -> { Configuration.current }, http_client: nil, logger: nil)
      @configuration = configuration
      @http_client = http_client
      @logger = logger
      @mutex = Mutex.new
      @registration = Mutex.new
      @entry = nil
      @retry_registration_at = nil
    end

    # The receiver, +nil+ while the receiver is switched off.
    #
    # Raises Configuration::Error or EasySsf::ConfigurationError if it cannot be built.
    def receiver
      entry&.receiver
    end

    # The push endpoint of the receiver as a Rack application, +nil+ while it is switched off.
    def push_app
      entry&.push_app
    end

    # Looks up or registers the streams at the transmitter, on the thread of the caller: finds the
    # stream of OpenProject, brings it in line with the configuration or creates it. Returns the
    # streams (EasySsf::StreamConfiguration).
    #
    # Raises EasySsf::Error if the transmitter cannot be called or refuses.
    def register_streams!
      current = entry
      return [] if current.nil?

      @registration.synchronize do
        current.receiver.transmitters.filter_map do |transmitter|
          register_transmitter(transmitter, current.configuration)
        end
      end
    end

    # Makes sure this process knows its streams, which is where the audience of the SETs comes
    # from. A process learns them once; until then every SET is answered with 503. A failure is
    # logged and tried again after REGISTRATION_RETRY_INTERVAL.
    def ensure_streams_known
      receiver = self.receiver
      return if receiver.nil? || streams_known?(receiver)

      @registration.synchronize do
        next if streams_known?(receiver) || !registration_due?

        register_unknown_streams(receiver)
      end
      nil
    end

    # Forgets the receiver; the next call builds a new one.
    def delete_stream!(transmitter_issuer)
      current = entry
      return false if current.nil?

      @registration.synchronize do
        transmitter = current.receiver.transmitters.find { |candidate| candidate.issuer == transmitter_issuer }
        return false if transmitter.nil? || transmitter.stream_client.nil? || transmitter.stream.configuration.nil?

        transmitter.stream_client.delete_stream(transmitter.stream.configuration.stream_id)
        transmitter.stream.configuration = nil
        true
      end
    rescue EasySsf::StreamError => e
      raise unless e.status == 404

      false
    end

    def stream_status!(transmitter_issuer)
      current = entry
      return nil if current.nil?

      @registration.synchronize do
        transmitter = current.receiver.transmitters.find { |candidate| candidate.issuer == transmitter_issuer }
        return nil if transmitter.nil? || transmitter.stream_client.nil? || transmitter.stream.stream_id.nil?

        transmitter.stream_client.status(transmitter.stream.stream_id)
      end
    end

    def update_stream_status!(transmitter_issuer, status, reason: nil)
      current = entry
      return nil if current.nil?

      @registration.synchronize do
        transmitter = current.receiver.transmitters.find { |candidate| candidate.issuer == transmitter_issuer }
        raise Configuration::Error, "No stream is registered for #{transmitter_issuer}" if
          transmitter.nil? || transmitter.stream_client.nil? || transmitter.stream.stream_id.nil?

        transmitter.stream_client.update_status(transmitter.stream.stream_id, status, reason:)
      end
    end

    def request_stream_verification!(transmitter_issuer)
      current = entry
      return nil if current.nil?

      @registration.synchronize do
        transmitter = current.receiver.transmitters.find { |candidate| candidate.issuer == transmitter_issuer }
        raise Configuration::Error, "No stream is registered for #{transmitter_issuer}" if
          transmitter.nil? || transmitter.stream_client.nil? || transmitter.stream.stream_id.nil?

        transmitter.verification.request_verification(transmitter.stream_client, transmitter.stream.stream_id)
      end
    end

    def reset!
      @mutex.synchronize { replace(nil) }
      nil
    end

    private

    def register_transmitter(transmitter, configuration)
      stream = transmitter.registrar&.register
      return stream unless stream && transmitter.issuer == configuration.transmitter_issuer &&
                           transmitter.registrar.manages_stream? && configuration.manages_push_authorization?

      update_push_authorization(transmitter, stream)
    rescue EasySsf::StreamError => e
      raise unless configuration.manages_push_authorization?

      raise EasySsf::StreamError.new(e.status, nil, "SSF stream registration failed (HTTP status #{e.status})"), cause: nil
    end

    def update_push_authorization(transmitter, stream)
      raise Configuration::Error, "Authorization headers require push delivery" unless stream.delivery_method_uri == EasySsf::PUSH_URI

      desired = EasySsf::StreamConfiguration.push(stream.delivery_endpoint_url,
                                                  authorization_header: transmitter.push_authorization_header)
      updated = transmitter.stream_client.update_stream(stream.stream_id, "delivery" => desired.claims.fetch("delivery"))
      transmitter.stream.configuration = updated
      updated
    end

    def logger
      @logger || Rails.logger
    end

    def entry
      configuration = @configuration.call
      return reset! unless configuration.enabled?

      fingerprint = configuration.fingerprint
      @mutex.synchronize do
        current = @entry
        next current if current && current.pid == Process.pid && current.fingerprint == fingerprint

        replace(build(configuration, fingerprint))
      end
    end

    def build(configuration, fingerprint)
      receiver = EasySsf::Receiver.new(
        configuration.receiver_config,
        session_terminator: SessionTerminator.new(issuer: configuration.transmitter_issuer, logger:),
        handlers: configuration.managed_actions? ? [EventHandler.new(configuration)] : [],
        http_client: @http_client,
        logger:
      )
      logger.info { "[SSF] Receiving security events of #{configuration.transmitter_issuer} at #{PUSH_PATH}" }
      Entry.new(Process.pid, fingerprint, receiver, EasySsf::Rack.push_app_for(receiver), configuration)
    end

    def replace(entry)
      previous = @entry
      @entry = entry
      @retry_registration_at = nil
      # the receiver of the parent process is not ours to close
      previous.receiver.close if previous && previous.pid == Process.pid
      entry
    rescue StandardError => e
      logger.warn { "[SSF] Could not close the previous receiver: #{e.class}: #{e.message}" }
      entry
    end

    def streams_known?(receiver)
      receiver.transmitters.none? { |transmitter| stream_unknown?(transmitter) }
    end

    def stream_unknown?(transmitter)
      !transmitter.registrar.nil? && transmitter.stream.configuration.nil?
    end

    def registration_due?
      @retry_registration_at.nil? || monotonic_now >= @retry_registration_at
    end

    def register_unknown_streams(receiver)
      receiver.transmitters.each do |transmitter|
        transmitter.registrar.register if stream_unknown?(transmitter)
      end
      @retry_registration_at = nil
    rescue StandardError => e
      @retry_registration_at = monotonic_now + REGISTRATION_RETRY_INTERVAL
      log_registration_failure(receiver, e)
    end

    def log_registration_failure(receiver, error)
      if error.is_a?(EasySsf::StreamError) && receiver.transmitters.any?(&:push_authorization_header)
        logger.warn { "[SSF] Could not look up the stream at the transmitter: #{error.class} (HTTP status #{error.status})" }
      else
        logger.warn { "[SSF] Could not look up the stream at the transmitter: #{error.class}: #{error.message}" }
      end
    end

    def monotonic_now
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end
  end
end
