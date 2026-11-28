-- SSH identification and algorithm offer (SshInfo as JSON), SSH servers only.
ALTER TABLE services ADD COLUMN ssh_json TEXT;
