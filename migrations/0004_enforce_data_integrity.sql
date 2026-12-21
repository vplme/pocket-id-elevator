-- Copy before installing triggers so existing records do not generate events.
ALTER TABLE grants RENAME TO old_grants;
CREATE TABLE grants(
 id INTEGER PRIMARY KEY, uid TEXT NOT NULL, started INTEGER NOT NULL,
 ends INTEGER NOT NULL CHECK(typeof(started)='integer' AND typeof(ends)='integer' AND ends>started), reason TEXT NOT NULL,
 revoked INTEGER, role TEXT NOT NULL DEFAULT 'pocket-id-admin'
);
INSERT INTO grants(id,uid,started,ends,reason,revoked,role)
 SELECT rowid,uid,started,ends,reason,revoked,role FROM old_grants;
DROP TABLE old_grants;
CREATE INDEX by_user ON grants(uid,ends);

-- Rebuild both sides of the foreign key with enforcement enabled.
ALTER TABLE requests RENAME TO old_requests;
ALTER TABLE votes RENAME TO old_votes;
CREATE TABLE requests(
 id TEXT PRIMARY KEY NOT NULL, uid TEXT NOT NULL,
 minutes INTEGER NOT NULL CHECK(typeof(minutes)='integer' AND minutes>0), reason TEXT NOT NULL,
 deadline INTEGER NOT NULL, state TEXT NOT NULL CHECK(state IN
 ('Pending','Approved','Activated','Rejected','Cancelled','Timed out','Policy changed')),
 role TEXT NOT NULL DEFAULT 'pocket-id-admin'
);
INSERT INTO requests(id,uid,minutes,reason,deadline,state,role)
 SELECT id,uid,minutes,reason,deadline,state,role FROM old_requests;
CREATE TABLE votes(
 request TEXT NOT NULL REFERENCES requests(id), voter TEXT NOT NULL,
 PRIMARY KEY(request,voter)
);
INSERT INTO votes(request,voter) SELECT request,voter FROM old_votes;
DROP TABLE old_votes;
DROP TABLE old_requests;
CREATE UNIQUE INDEX outstanding ON requests(uid,role) WHERE state IN ('Pending','Approved');

ALTER TABLE resets RENAME TO old_resets;
CREATE TABLE resets(uid TEXT NOT NULL, requested INTEGER NOT NULL, PRIMARY KEY(uid,requested));
INSERT INTO resets(uid,requested) SELECT uid,requested FROM old_resets;
DROP TABLE old_resets;

ALTER TABLE managed_groups RENAME TO old_groups;
CREATE TABLE managed_groups(role TEXT PRIMARY KEY NOT NULL, id TEXT UNIQUE NOT NULL, name TEXT NOT NULL);
INSERT INTO managed_groups(role,id,name) SELECT role,id,name FROM old_groups;
DROP TABLE old_groups;

ALTER TABLE passkeys RENAME TO old_keys;
CREATE TABLE passkeys(
 id TEXT PRIMARY KEY NOT NULL, uid TEXT NOT NULL, label TEXT NOT NULL,
 credential TEXT UNIQUE NOT NULL, data TEXT NOT NULL
);
INSERT INTO passkeys(rowid,id,uid,label,credential,data)
 SELECT rowid,id,uid,label,credential,data FROM old_keys;
DROP TABLE old_keys;
CREATE INDEX keys_by_owner ON passkeys(uid);

CREATE TRIGGER record AFTER INSERT ON grants BEGIN
 INSERT INTO audit(at,uid,event,reason) VALUES(new.started,new.uid,new.role||' · Grant '||((new.ends-new.started)/60)||' min',new.reason);
END;
CREATE TRIGGER request_created AFTER INSERT ON requests BEGIN
 INSERT INTO audit(at,uid,event,reason) VALUES(unixepoch(),new.uid,new.role||' · Requested '||new.minutes||' min · '||new.id,new.reason);
END;
CREATE TRIGGER request_changed AFTER UPDATE OF state ON requests BEGIN
 INSERT INTO audit(at,uid,event,reason) VALUES(unixepoch(),new.uid,new.role||' · '||new.state||' · '||new.id,new.reason);
END;
