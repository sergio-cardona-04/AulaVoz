CREATE TABLE IF NOT EXISTS schools (id text PRIMARY KEY, name text UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS members (
 id text PRIMARY KEY, school text NOT NULL REFERENCES schools(id), username text UNIQUE NOT NULL,
 password_hash text NOT NULL, role text NOT NULL CHECK(role IN ('admin','capturista','lector')));
CREATE TABLE IF NOT EXISTS notices (
 id text PRIMARY KEY, school text NOT NULL REFERENCES schools(id), title text NOT NULL,
 body text NOT NULL, retired integer NOT NULL DEFAULT 0 CHECK(retired IN (0,1)));
CREATE INDEX IF NOT EXISTS notices_school ON notices(school,retired);
CREATE TABLE IF NOT EXISTS events (
 id text PRIMARY KEY, school text NOT NULL REFERENCES schools(id), notice text NOT NULL REFERENCES notices(id),
 happened text NOT NULL, action text NOT NULL, actor text NOT NULL, sent integer NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS events_pending ON events(school,notice,sent);

CREATE TABLE IF NOT EXISTS invitations (
 token_hash text PRIMARY KEY,
 school text NOT NULL REFERENCES schools(id),
 expires_at bigint NOT NULL
);
