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

require "spec_helper"
require "easy_ssf/testing"

RSpec.describe SharedSignals::RegisterStreamJob do
  let(:transmitter) { EasySsf::Testing::TestTransmitter.new }
  let(:registry) { OpenProject::SharedSignals::ReceiverRegistry.new(http_client: transmitter.client) }

  before do
    create(:oidc_provider,
           issuer: transmitter.issuer,
           token_endpoint: transmitter.token_url,
           client_id: EasySsf::Testing::CLIENT_ID,
           client_secret: EasySsf::Testing::CLIENT_SECRET)
    allow(OpenProject::SharedSignals).to receive(:registry).and_return(registry)
  end

  it "does nothing while switched off" do
    described_class.perform_now
    expect(transmitter.streams).to be_empty
  end

  context "when switched on", with_settings: { shared_signals: { "enabled" => true } } do
    it "creates the stream once" do
      2.times { described_class.perform_now }
      expect(transmitter.streams.size).to eq 1
    end

    it "does not fail while the transmitter is unavailable" do
      transmitter.set_available(false)
      expect { described_class.perform_now }.not_to raise_error
      expect(transmitter.streams).to be_empty
    end
  end
end
