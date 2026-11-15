import unittest
from geography.sync import owner_code,event_countries

class OwnershipTests(unittest.TestCase):
    def test_no_inference(self):
        self.assertEqual(owner_code([],{'SYR':{}}),'')
    def test_exact_valid_code(self):
        self.assertEqual(owner_code([{'value':'asset-country:SYR'}],{'SYR':{}}),'SYR')
        self.assertEqual(owner_code([{'value':'asset-country:syr'}],{'SYR':{}}),'SYR')
    def test_ambiguous_or_invalid_labels(self):
        for values in [['asset-country:XXX'],['asset-country:SYR','asset-country:USA']]:
            self.assertEqual(owner_code([{'value':x} for x in values],{'SYR':{},'USA':{}}),'')
    def test_same_rules_for_every_source(self):
        assets=[{'id':'p','kind':'domain','value':'example.test','include_subdomains':True,'country_code':'SYR'},
                {'id':'c','kind':'domain','value':'special.example.test','country_code':'USA'}]
        for source in ['leakradar','paste','future-source']:
            self.assertEqual(event_countries({'source':source,'observables':[{'type':'url','value':'https://special.example.test/a'}]},assets,[]),['USA'])
            self.assertEqual(event_countries({'source':source,'observables':[{'type':'domain','value':'notexample.test'}]},assets,[]),[])
    def test_removal_and_inactive(self):
        a={'id':'a','kind':'ip','value':'192.0.2.1','country_code':'SYR'}
        e={'observables':[{'type':'ipv4','value':'192.0.2.1'}]}
        self.assertEqual(event_countries(e,[a],[]),['SYR'])
        a['active']=False
        self.assertEqual(event_countries(e,[a],[]),[])

if __name__=='__main__':unittest.main()
