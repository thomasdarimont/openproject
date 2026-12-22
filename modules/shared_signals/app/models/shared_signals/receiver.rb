# frozen_string_literal: true

#-- copyright
# OpenProject is an open source project management software.
# Copyright (C) the OpenProject GmbH
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License version 3.
#++

module SharedSignals
  class Receiver < ApplicationRecord
    self.table_name = "shared_signals_receivers"

    before_validation :normalize_alias

    validates :name, presence: true, uniqueness: true
    validates :transmitter_issuer, presence: true

    def push_path
      "#{OpenProject::SharedSignals::PUSH_PATH}/#{name}"
    end

    private

    def normalize_alias
      self.name = name.to_s.parameterize
    end
  end
end
