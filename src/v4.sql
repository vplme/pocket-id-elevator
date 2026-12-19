-- An empty role denotes a user-wide cutoff.
CREATE TABLE invalidations (
    uid TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('panic','reset','end')),
    role TEXT NOT NULL CHECK((kind='end') = (role<>'')),
    at INTEGER NOT NULL,
    PRIMARY KEY(uid,kind,role)
);

-- Before role support, End now always referred to the admin role.
INSERT INTO invalidations(uid,kind,role,at)
SELECT uid, CASE event WHEN 'Panic' THEN 'panic' ELSE 'reset' END, '', max(at)
FROM audit WHERE event IN ('Panic','Passkey reset') GROUP BY uid,event;

INSERT INTO invalidations(uid,kind,role,at)
SELECT uid,'end',CASE reason WHEN 'User requested' THEN 'pocket-id-admin' ELSE reason END AS role,max(at)
FROM audit WHERE event='End now' GROUP BY uid,role;
