"""Rebuild the offline address reference tables from local published data.
No observed addresses and no per-IP service calls are used by this tool.
"""
import csv, gzip, hashlib, ipaddress, json, re, struct, sys, unicodedata
from pathlib import Path
from socket import inet_pton,AF_INET,AF_INET6
src=Path(sys.argv[1])
asof=sys.argv[2]
vendors_asof=sys.argv[3]
if not all(re.fullmatch(r'\d{4}-\d{2}-\d{2}',d) for d in (asof,vendors_asof)):
    raise ValueError('snapshot date')
dest=Path(__file__).resolve().parents[1]/'networkdata'
dest.mkdir(exist_ok=True)
files={
'asn.tsv.gz':'https://iptoasn.com/data/ip2asn-combined.tsv.gz',
'oui.csv':'https://standards-oui.ieee.org/oui/oui.csv',
'mam.csv':'https://standards-oui.ieee.org/oui28/mam.csv',
'oui36.csv':'https://standards-oui.ieee.org/oui36/oui36.csv',
'ipv4.json':'https://data.iana.org/rdap/ipv4.json',
'ipv6.json':'https://data.iana.org/rdap/ipv6.json',
'special-v4.csv':'https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv',
'special-v6.csv':'https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv'
}
def label(s):
    s=''.join(c if unicodedata.category(c)[0]!='C' else ' ' for c in s)
    return ' '.join(s.split())[:170]
def rows(name):
    with (src/name).open(encoding='utf-8-sig',newline='') as f:
        yield from csv.DictReader(f)
def save(name,raw):
    with (dest/name).open('wb') as f:
        with gzip.GzipFile(filename='',mode='wb',compresslevel=7,fileobj=f,mtime=0) as out:
            out.write(raw)
def encode(data):
    return json.dumps(data,ensure_ascii=False,separators=(',',':'),sort_keys=True).encode()
vendors={}
for filename,size in [('oui.csv',6),('mam.csv',7),('oui36.csv',9)]:
    for row in rows(filename):
        prefix=row['Assignment'].strip().upper()
        if len(prefix)!=size or not re.fullmatch('[0-9A-F]+',prefix):
            raise ValueError(filename)
        name=label(row['Organization Name'])
        if name and name.lower() not in ['private','ieee registration authority']:
            if prefix in vendors and vendors[prefix]!=name: vendors[prefix]=''
            else:vendors[prefix]=name
if len(vendors)<45000:raise ValueError('incomplete vendor index')
registry={}
reserved={}
for family in ['v4','v6']:
    for ranges,urls in json.loads((src/('ip'+family+'.json')).read_bytes())['services']:
        base=next(x for x in urls if x.startswith('https://'))
        for cidr in ranges:registry[str(ipaddress.ip_network(cidr))]=base
    for row in rows('special-'+family+'.csv'):
        for value in row['Address Block'].split(','):
            cidr=value.strip().split(' ')[0]
            reserved[str(ipaddress.ip_network(cidr))]=label(row['Name'].strip('"'))
owners=[]
ids={}
streams=[bytearray(),bytearray()]
last=[b'',b'']
with gzip.open(src/'asn.tsv.gz','rt',encoding='utf-8') as f:
    for line in f:
        start,end,asn,country,owner=line.rstrip('\n\r').split('\t',4)
        if asn=='0':continue
        if not 0<int(asn)<2**32:raise ValueError('ASN')
        if not re.fullmatch('[A-Z]{2}',country) or country in ('ZZ','XX'):country=''
        i=int(':' in start)
        af=AF_INET6 if i else AF_INET
        a,b=inet_pton(af,start),inet_pton(af,end)
        if a>b or a<=last[i]:
            raise ValueError('unsorted or overlapping network range '+start)
        last[i]=b
        key=(asn,country,owner)
        if key not in ids:
            ids[key]=len(owners)
            owners.append({'asn':int(asn),'country':country,'name':label(owner)})
        streams[i].extend(a+b+struct.pack('>I',ids[key]))
counts=[len(streams[0])//12,len(streams[1])//36]
if counts[0]<300000 or counts[1]<50000 or len(owners)<50000:raise ValueError('incomplete ranges')
save('ipv4.bin.gz',streams[0])
save('ipv6.bin.gz',streams[1])
save('labels.json.gz',encode({'owners':owners,'vendors':vendors,'registries':registry,'special':reserved,'asnDate':asof,'vendorDate':vendors_asof}))
manifest={'asnDate':asof,'vendorDate':vendors_asof,'ipv4Ranges':counts[0],'ipv6Ranges':counts[1],'networks':len(owners),'vendors':len(vendors),
    'sources':{v:hashlib.sha256((src/k).read_bytes()).hexdigest() for k,v in files.items()},
    'artifacts':{f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(dest.glob('*.gz'))}}
(dest/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n',encoding='utf-8')
print('IP ranges',counts,'networks',len(owners),'vendors',len(vendors))
