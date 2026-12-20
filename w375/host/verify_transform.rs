include!("decode.rs");
fn main(){for n in std::env::args().skip(1){
    let packed=std::fs::read(format!("lanes{n}")).unwrap();
    let raw=std::fs::read(format!("raw{n}")).unwrap();
    let restored=unpack(&packed,raw.len()).unwrap();assert!(raw==restored);println!("{n}: round trip exact");
}}
