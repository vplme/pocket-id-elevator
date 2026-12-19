DROP TRIGGER record;
DROP TRIGGER request_created;
DROP TRIGGER request_changed;
ALTER TABLE audit RENAME TO old_audit;
CREATE TABLE audit(
 id INTEGER PRIMARY KEY, at INTEGER NOT NULL, uid TEXT NOT NULL,
 event TEXT NOT NULL, reason TEXT NOT NULL, kind TEXT NOT NULL, role TEXT
);
-- Keep insertion order and original messages without guessing roles from prose.
INSERT INTO audit(id,at,uid,event,reason,kind)
 SELECT rowid,at,uid,event,reason,'legacy' FROM old_audit;
DROP TABLE old_audit;
CREATE INDEX history ON audit(uid,at);

CREATE TRIGGER record AFTER INSERT ON grants BEGIN
 INSERT INTO audit(at,uid,event,reason,kind,role)
 VALUES(new.started,new.uid,new.role||' · Grant '||((new.ends-new.started)/60)||' min',new.reason,'grant',new.role);
END;
CREATE TRIGGER request_created AFTER INSERT ON requests BEGIN
 INSERT INTO audit(at,uid,event,reason,kind,role)
 VALUES(unixepoch(),new.uid,new.role||' · Requested '||new.minutes||' min · '||new.id,new.reason,'request',new.role);
END;
CREATE TRIGGER request_changed AFTER UPDATE OF state ON requests BEGIN
 INSERT INTO audit(at,uid,event,reason,kind,role)
 VALUES(unixepoch(),new.uid,new.role||' · '||new.state||' · '||new.id,new.reason,'request_state',new.role);
END;
