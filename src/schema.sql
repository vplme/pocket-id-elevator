CREATE TABLE IF NOT EXISTS grants(uid TEXT NOT NULL, started INTEGER NOT NULL, ends INTEGER NOT NULL, reason TEXT NOT NULL, revoked INTEGER);
CREATE INDEX IF NOT EXISTS by_user ON grants(uid,ends);
CREATE TABLE IF NOT EXISTS audit(at INTEGER NOT NULL, uid TEXT NOT NULL, event TEXT NOT NULL, reason TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS history ON audit(uid,at);
CREATE TRIGGER IF NOT EXISTS record AFTER INSERT ON grants BEGIN
INSERT INTO audit VALUES(new.started,new.uid,'Grant '||((new.ends-new.started)/60)||' min',new.reason);
END;
