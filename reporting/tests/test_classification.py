import unittest
from platform_common.classification import classify, normalize_value, within_period

class ClassificationTests(unittest.TestCase):
    def setUp(self):
        self.cats=[{'id':'h','name':'حمص','active':True},{'id':'d','name':'قسم','parent_id':'h','active':True}]
        self.assets=[{'id':'a','kind':'domain','value':'example.com','category_ids':['h'],'include_subdomains':True,'active':True},
                     {'id':'b','kind':'domain','value':'special.example.com','category_ids':['d'],'active':True},
                     {'id':'ip','kind':'ip','value':'2001:db8::1','category_ids':['h'],'active':True}]
    def event(self,value,kind='domain',source='one'):
        return {'source':source,'observables':[{'type':kind,'value':value}]}
    def test_boundary(self):
        self.assertEqual(classify(self.event('badexample.com'),self.assets,self.cats)['category_ids'],[])
    def test_subdomain(self):
        self.assertEqual(classify(self.event('x.example.com'),self.assets,self.cats)['asset_ids'],['a'])
    def test_override_and_ancestor(self):
        r=classify(self.event('special.example.com'),self.assets,self.cats)
        self.assertEqual(r['asset_ids'],['b']); self.assertEqual(r['category_ids'],['d','h'])
    def test_sources_share_classification(self):
        for s in ['leakradar','paste','misp']:
            self.assertEqual(classify(self.event('example.com',source=s),self.assets,self.cats)['category_ids'],['h'])
    def test_url_ipv6(self):
        self.assertEqual(classify(self.event('https://[2001:db8::1]:443/a','url'),self.assets,self.cats)['asset_ids'],['ip'])
    def test_email(self):
        self.assertEqual(classify(self.event('user@special.example.com','email'),self.assets,self.cats)['asset_ids'],['b'])
    def test_disabled_subdomains(self):
        self.assets[0]['include_subdomains']=False
        self.assertEqual(classify(self.event('x.example.com'),self.assets,self.cats)['asset_ids'],[])
    def test_shared_and_disabled(self):
        self.assets[0]['category_ids']=['h','d']
        self.assertEqual(classify(self.event('example.com'),self.assets,self.cats)['category_ids'],['d','h'])
        self.assets[0]['active']=False
        self.assertEqual(classify(self.event('example.com'),self.assets,self.cats)['asset_ids'],[])
    def test_normalize(self):
        self.assertEqual(normalize_value('domain','EXAMPLE.COM.'),'example.com')
        self.assertEqual(normalize_value('ip','2001:0db8::1'),'2001:db8::1')
        with self.assertRaises(ValueError):normalize_value('domain','https://example.com')
    def test_week_boundary(self):
        self.assertTrue(within_period('2026-09-27T21:00:00Z','2026-09-28','2026-09-28'))
        self.assertFalse(within_period('2026-09-28T21:00:00Z','2026-09-28','2026-09-28'))

if __name__=='__main__':unittest.main()
