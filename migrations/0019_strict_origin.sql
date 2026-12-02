-- Optional per-site origin check for event ingestion (audit M-2).
-- Off by default (0): /api/event only checks that the reported page URL belongs to
-- the site's domain, which anyone who knows the site's public api_key can satisfy
-- from anywhere. With strict_origin = 1, the request's Origin (else Referer)
-- hostname must also belong to the site's domain, so forged stats need a browser
-- actually on the site. It stays opt-in because browsers that send neither header
-- (rare, e.g. some privacy setups) would have their legitimate visits dropped.
ALTER TABLE sites ADD COLUMN strict_origin INTEGER NOT NULL DEFAULT 0;
