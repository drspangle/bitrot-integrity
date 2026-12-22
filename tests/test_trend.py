import datetime as dt,json
import scanner,test_worker
class Trend(test_worker.WorkerTest):
 def check(self,day,pace=0,hour=9,age=5):
  t=dt.datetime(2020,6,day,hour)
  a=scanner.Audit(self.root,dict(self.cfg,verification_days=30,scan_end_hour=8))
  try:
   with a.db:a.db.execute("insert or replace into files(id,path,size,mtime,seen,last_verified,complete) values('x','dummy',30000,0,1,?,1)",(t.timestamp()-age*86400,))
   a.put('rolling_day',t.date().isoformat())
   a.put('rolling_old_bytes',pace)
   scanner.check_rotation(a,t.timestamp())
   return tuple(a.alerts.db.execute("select count(*),count(case when resolved is null then 1 end) from messages where incident_key='coverage-age'").fetchone())
  finally:a.close()
 def test_trend(self):
  for d in [1,1,2]:self.assertEqual(self.check(d),(0,0))
  self.assertEqual(self.check(3,hour=7),(0,0))
  self.assertEqual(self.check(3),(1,1))
  self.assertEqual(self.check(4),(1,1))
  self.assertEqual(self.check(5,950),(1,0))
  for d in [6,7]:self.assertEqual(self.check(d,1000,age=31),(1,0))
  self.assertEqual(self.check(8,1000,age=31),(2,1))
 def test_isolated(self):
  for d,p in [(1,1),(2,1000),(3,1),(4,1),(6,1)]:self.assertEqual(self.check(d,p),(0,0))
