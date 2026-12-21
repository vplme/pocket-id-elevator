DROP INDEX by_user;
CREATE INDEX grants_unrevoked ON grants(role,uid,ends) WHERE revoked IS NULL;
CREATE INDEX grants_history ON grants(uid,role,started DESC);
CREATE INDEX votes_by_voter ON votes(voter,request);
