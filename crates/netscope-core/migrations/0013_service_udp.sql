-- What a UDP service told about itself (UdpInfo as JSON), UDP services only.
ALTER TABLE services ADD COLUMN udp_json TEXT;
