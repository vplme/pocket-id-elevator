CREATE TABLE IF NOT EXISTS grants(uid TEXT NOT NULL, started INTEGER NOT NULL, ends INTEGER NOT NULL, reason TEXT NOT NULL, revoked INTEGER);
CREATE INDEX IF NOT EXISTS by_user ON grants(uid,ends);
CREATE TABLE IF NOT EXISTS audit(at INTEGER NOT NULL, uid TEXT NOT NULL, event TEXT NOT NULL, reason TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS history ON audit(uid,at);
CREATE TRIGGER IF NOT EXISTS record AFTER INSERT ON grants BEGIN
INSERT INTO audit VALUES(new.started,new.uid,'Grant '||((new.ends-new.started)/60)||' min',new.reason);
END;

CREATE TABLE IF NOT EXISTS requests(
 id TEXT PRIMARY KEY, uid TEXT NOT NULL, minutes INTEGER NOT NULL,
 reason TEXT NOT NULL, deadline INTEGER NOT NULL, state TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS outstanding ON requests(uid) WHERE state IN ('Pending','Approved');
CREATE TABLE IF NOT EXISTS votes(
 request TEXT NOT NULL REFERENCES requests(id), voter TEXT NOT NULL,
 PRIMARY KEY(request,voter)
);
CREATE TRIGGER IF NOT EXISTS request_created AFTER INSERT ON requests BEGIN
 INSERT INTO audit VALUES(unixepoch(),new.uid,'Requested '||new.minutes||' min · '||new.id,new.reason);
END;
CREATE TRIGGER IF NOT EXISTS request_changed AFTER UPDATE OF state ON requests BEGIN
 INSERT INTO audit VALUES(unixepoch(),new.uid,new.state||' · '||new.id,new.reason);
END;

CREATE TABLE IF NOT EXISTS passkeys(
 id TEXT PRIMARY KEY, uid TEXT NOT NULL, label TEXT NOT NULL,
 credential TEXT UNIQUE NOT NULL, data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS keys_by_owner ON passkeys(uid);
CREATE TABLE IF NOT EXISTS resets(uid TEXT, requested INTEGER, PRIMARY KEY(uid,requested));
CREATE TABLE IF NOT EXISTS challenges(id TEXT PRIMARY KEY, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS approval_policy(singleton INTEGER PRIMARY KEY CHECK(singleton=1), rules TEXT NOT NULL);
