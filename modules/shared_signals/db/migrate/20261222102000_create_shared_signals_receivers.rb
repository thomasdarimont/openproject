# frozen_string_literal: true

#-- copyright
# OpenProject is an open source project management software.
# Copyright (C) the OpenProject GmbH
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License version 3.
#++

class CreateSharedSignalsReceivers < ActiveRecord::Migration[8.1]
  def change
    create_table :shared_signals_receivers do |t|
      t.string :name, null: false
      t.boolean :enabled, null: false, default: true
      t.string :transmitter_issuer, null: false
      t.jsonb :settings, null: false, default: {}
      t.timestamps
    end

    add_index :shared_signals_receivers, :name, unique: true
  end
end
