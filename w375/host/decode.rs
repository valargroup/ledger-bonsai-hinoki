// Packed streams contain byte tags, low words, then high words. All lengths
// and both digests are pinned in the signed test binary, separately per size.
fn unpack(data:&[u8],expected:usize)->Option<Vec<u8>>{
    if data.len()!=expected.checked_add(8)? {return None}
    let u32_at=|start|u32::from_le_bytes(data[start..start+4].try_into().unwrap()) as usize;
    let count=u32_at(0);
    let size=u32_at(4);
    let (tags,words)=data.get(8..)?.split_at_checked(count)?;
    let (lo,hi)=words.split_at_checked(size)?;
    let mut lo=lo.chunks_exact(2);
    let mut hi=hi.chunks_exact(2);
    let mut out=Vec::with_capacity(expected);
    let mut last=[0u32;8];
    let mut idx=0;
    for &tag in tags {
        out.push(tag);
        let width=match tag {251=>2,252=>4,_=>continue};
        if expected-out.len()<width {continue;}
        let mut delta=u16::from_le_bytes(lo.next()?.try_into().ok()?) as u32;
        if width==4 {delta|=(u16::from_le_bytes(hi.next()?.try_into().ok()?) as u32)<<16;}
        let mut x=last[idx].wrapping_add((delta>>1)^0u32.wrapping_sub(delta&1));
        if width==2{x&=0xffff;}
        last[idx]=x;idx=(idx+1)&7;
        out.extend_from_slice(&x.to_le_bytes()[..width]);
    }
    (out.len()==expected && lo.len()==0 && hi.len()==0).then_some(out)
}
