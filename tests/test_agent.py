import unittest
from agent import correlate,run
class Tests(unittest.TestCase):
 def test_source(self): self.assertEqual(len(correlate([{"id":"1","source":"192.0.2.1"}],[{"ip":"192.0.2.1"}])),1)
 def test_destination(self): self.assertEqual(len(correlate([{"id":"1","destination":"192.0.2.1"}],[{"ip":"192.0.2.1"}])),1)
 def test_no_match(self): self.assertEqual(correlate([{"id":"1","source":"192.0.2.2"}],[{"ip":"192.0.2.1"}]),[])
 def test_invalid(self): self.assertEqual(correlate([{"id":"1","source":"bad"}],[{"ip":"bad"}]),[])
 def test_ipv6(self): self.assertEqual(len(correlate([{"id":"1","source":"2001:db8::1"}],[{"ip":"2001:0db8::1"}])),1)
 def test_duplicate(self): self.assertEqual(len(correlate([{"id":"1","source":"192.0.2.1"}],[{"ip":"192.0.2.1"},{"ip":"192.0.2.1"}])[0]["matched_ips"]),1)
 def test_advisory(self): self.assertEqual(run([{"id":"1","source":"192.0.2.1"}],[{"ip":"192.0.2.1"}])["advisory_playbook"][0]["execution"],"not_executed")
 def test_empty(self): self.assertEqual(run([],[])["findings"],[])
 def test_type(self):
  with self.assertRaises(ValueError): run({},[])
 def test_limit(self):
  with self.assertRaises(ValueError): run([{}]*1001,[])
