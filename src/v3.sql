ALTER TABLE grants ADD COLUMN role TEXT NOT NULL DEFAULT 'pocket-id-admin';
ALTER TABLE requests ADD COLUMN role TEXT NOT NULL DEFAULT 'pocket-id-admin';
DROP INDEX outstanding;
CREATE UNIQUE INDEX outstanding ON requests(uid,role) WHERE state IN ('Pending','Approved');
CREATE TABLE managed_groups(role TEXT PRIMARY KEY, id TEXT UNIQUE NOT NULL, name TEXT NOT NULL);
DROP TRIGGER record;
DROP TRIGGER request_created;
DROP TRIGGER request_changed;
CREATE TRIGGER record AFTER INSERT ON grants BEGIN
 INSERT INTO audit VALUES(new.started,new.uid,new.role||' · Grant '||((new.ends-new.started)/60)||' min',new.reason);
END;
CREATE TRIGGER request_created AFTER INSERT ON requests BEGIN
 INSERT INTO audit VALUES(unixepoch(),new.uid,new.role||' · Requested '||new.minutes||' min · '||new.id,new.reason);
END;
CREATE TRIGGER request_changed AFTER UPDATE OF state ON requests BEGIN
 INSERT INTO audit VALUES(unixepoch(),new.uid,new.role||' · '||new.state||' · '||new.id,new.reason);
END;
PRAGMA user_version=3;
