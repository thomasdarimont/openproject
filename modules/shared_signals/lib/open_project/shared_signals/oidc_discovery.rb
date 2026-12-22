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
# modify it under the terms of the GNU General Public License version 3.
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

require "multi_json"

module OpenProject::SharedSignals
  class OidcDiscovery
    def self.token_endpoint(issuer, allow_insecure_http: false)
      policy = EasySsf::UriPolicy.new(allow_insecure_http:)
      policy.check_issuer(issuer)
      metadata = fetch_metadata(issuer)
      endpoint = metadata["token_endpoint"]
      policy.check_endpoint(endpoint, "OpenID Connect token endpoint")
      unless OpenProject::SsrfProtection.safe_ip?(URI.parse(endpoint).host)
        raise Configuration::Error, "OpenID Connect token endpoint violates the SSRF policy"
      end

      endpoint
    rescue EasySsf::UriPolicyError, HTTPX::Error, JSON::ParserError, MultiJson::ParseError => e
      raise Configuration::Error, "OpenID Connect discovery failed: #{e.message}"
    end

    def self.fetch_metadata(issuer)
      response = OpenProject.httpx.get("#{issuer.delete_suffix('/')}/.well-known/openid-configuration")
      if response.is_a?(HTTPX::ErrorResponse)
        raise Configuration::Error, "OpenID Connect discovery failed: #{response.error.message}"
      end
      raise Configuration::Error, "OpenID Connect discovery failed (HTTP #{response.status})" unless response.status == 200

      metadata = response.json
      unless metadata.is_a?(Hash) && metadata["issuer"] == issuer
        raise Configuration::Error, "OpenID Connect discovery issuer does not match"
      end

      metadata
    end
    private_class_method :fetch_metadata
  end
end
