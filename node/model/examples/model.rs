//! The model as a program of its own: `model <weights.gguf>
//! <tokenizer.json>`, which an app starts with `vos_embed::Worker`.

fn main() -> std::io::Result<()> {
    let mut files = std::env::args_os().skip(1);
    let (Some(weights), Some(tokenizer)) = (files.next(), files.next()) else {
        eprintln!("give it the model's weights and its tokenizer.json");
        std::process::exit(2);
    };
    // A schema it fails on ends this program, and not the app.
    let model = vos_model::Model::new(weights, tokenizer).schemas();
    vos_extension::serve(model)
}
