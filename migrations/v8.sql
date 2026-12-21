DROP INDEX history;
CREATE INDEX audit_by_user ON audit(uid,id DESC);
