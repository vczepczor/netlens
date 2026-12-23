-- M11: STARTTLS offer of mail and FTP services, and the result of the opt-in
-- anonymous FTP check (StartTlsInfo / FtpInfo as JSON).
ALTER TABLE services ADD COLUMN starttls_json TEXT;
ALTER TABLE services ADD COLUMN ftp_json TEXT;
