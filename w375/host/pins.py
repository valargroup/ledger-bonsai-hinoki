from pathlib import Path
from hashlib import blake2s
raw=Path('raw2').read_bytes()
packed=Path('Keys/key2-20.bin').read_bytes()
expected=Path('Keys/digest.bin').read_bytes()
prog=Path('Keys/prover2.bin').read_bytes()
assert len(expected)==32 and prog.startswith(b'LAB408PK'+expected)
assert blake2s(prog).digest()==Path('Keys/prover2.pin').read_bytes()
for d in ['desk','iosmobile','metered']:
    path=Path(d)/'orchard/src/circuit/recovery/proof/pins406_2.rs'
    path.write_text(f'''fn reference(n:usize, mode:i32)->Option<(usize,[u8;32],usize,[u8;32],[u8;32])> {{
    if (n,mode)!=(2,20){{return None}}
    Some(({len(packed)},{list(blake2s(packed).digest())},{len(raw)},{list(blake2s(raw).digest())},{list(expected)}))
}}
''')
print('W375 key',expected.hex(),len(packed),len(prog))
