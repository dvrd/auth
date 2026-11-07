#!/usr/bin/env python3
"""Build core from a physical copy with no Saba, SQLite, curl or Surf sources."""
import argparse,hashlib,json,platform,re,shutil,subprocess,tempfile
from pathlib import Path
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--odin',required=True,type=Path);p.add_argument('--report',required=True,type=Path);a=p.parse_args()
source=Path(__file__).resolve().parents[1]/'core'
files=[f for f in source.glob('*.odin') if not f.name.endswith('_test.odin')]
for f in files:
 text=f.read_text()
 imports=re.findall(r'^import\s+(?:\w+\s+)?"([^"]+)"',text,re.M)
 assert all(x.startswith(('core:','base:')) for x in imports),(f.name,imports)
 code=re.sub(r'//[^\n]*', '', text)
 assert not re.search(r'context\.(user_ptr|allocator|temp_allocator|logger)',code),f.name
with tempfile.TemporaryDirectory(prefix='auth-core-closure-',dir=a.report.parent) as d:
 d=Path(d);(d/'core').mkdir()
 for f in files:shutil.copy2(f,d/'core'/f.name)
 (d/'main.odin').write_text('package main\nimport auth "core"\nmain :: proc(){assert(!auth.service_valid(nil))}\n')
 binary=d/'consumer';subprocess.run([str(a.odin),'build',str(d),'-warnings-as-errors','-out:'+str(binary)],check=True)
 subprocess.run([str(binary)],check=True)
 linked=''
 if platform.system()=='Darwin':
  linked=subprocess.check_output(['otool','-L',str(binary)],text=True)
  assert 'libcurl' not in linked.lower() and 'sqlite' not in linked.lower(),linked
 a.report.write_text(json.dumps({'passed':True,'copied_files':len(files),'files':{f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in files},'compiler':subprocess.check_output([str(a.odin),'version'],text=True).strip(),'linked_libraries':linked,'scope':'build/import/link gate, not behavior certification'},indent=2)+'\n')
print('Physical core-only closure passed')
