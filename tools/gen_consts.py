import sys
from pycrate_asn1dir import NGAP, S1AP
def dump(mod, prefix, out):
    m = mod.__dict__[prefix+'_Constants']
    procs, ies = [], []
    for n in dir(m):
        if not n.startswith('id_'): continue
        o = getattr(m, n)
        t = o._tr._name if getattr(o,'_tr',None) else o.__class__.__name__
        tn = str(getattr(o,'_typeref',None) or '')
        (procs if 'ProcedureCode' in tn else ies).append((n[3:], o._val))
    out.write(f'// generated from pycrate {prefix} constants\n')
    out.write(f'static const std::pair<int,const char*> {prefix.lower()}ProcNames[] = {{\n')
    for n,v in sorted(procs,key=lambda x:x[1]): out.write(f'  {{{v}, "{n}"}},\n')
    out.write('};\n')
    out.write(f'static const std::pair<int,const char*> {prefix.lower()}IeNames[] = {{\n')
    for n,v in sorted(ies,key=lambda x:x[1]): out.write(f'  {{{v}, "{n}"}},\n')
    out.write('};\n')
    return procs, ies
with open(sys.argv[1],'w') as f:
    f.write('#pragma once\n#include <utility>\n')
    p,i=dump(NGAP,'NGAP',f); print(len(p),len(i))
    p,i=dump(S1AP,'S1AP',f); print(len(p),len(i))
