use std::fs::File;

fn main() {
    let arquivo = File::open("dados.txt").unwrap();
    println!("{:?}", arquivo);
}
