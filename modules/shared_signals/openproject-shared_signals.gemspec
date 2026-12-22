Gem::Specification.new do |s|
  s.name        = "openproject-shared_signals"
  s.version     = "1.0.0"
  s.authors     = "OpenProject GmbH"
  s.email       = "info@openproject.com"
  s.summary     = "OpenProject Shared Signals"
  s.description = "Receives security events of the OpenID Shared Signals Framework (SSF) from the identity provider " \
                  "and ends the OpenProject sessions of a session the identity provider revoked."
  s.license     = "GPLv3"

  s.files = Dir["{app,config,db,lib}/**/*", "README.md"]

  s.add_dependency "easyssf-receiver"
  s.add_dependency "openproject-openid_connect"
  s.metadata["rubygems_mfa_required"] = "true"
end
