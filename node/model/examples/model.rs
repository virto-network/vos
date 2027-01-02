//! The model as a program of its own: `model-program <weights.gguf>
//! <tokenizer.json>`, which an app starts with `vos_embed::Worker`.

pub fn main() -> std::io::Result<()> {
    set_threads();
    let mut files = std::env::args_os().skip(1);
    let (Some(weights), Some(tokenizer)) = (files.next(), files.next()) else {
        eprintln!("give it the model's weights and its tokenizer.json");
        std::process::exit(2);
    };
    // A schema it fails on ends this program, and not the app. Past use, it
    // ends by itself, and the next request starts another.
    let model = vos_model::Model::new(weights, tokenizer).schemas().exits();
    vos_extension::serve(model)
}

/// Have candle take no more threads than help on Android, where it takes one
/// for every core, unless it was told how many.
fn set_threads() {
    const THREADS: &str = "CANDLE_NUM_THREADS";
    let told = [THREADS, "RAYON_NUM_THREADS"].map(std::env::var_os);
    if cfg!(target_os = "android")
        && told.iter().all(Option::is_none)
        && let Some(most) = vos_model::most_threads()
    {
        // SAFETY: no other thread is there yet to read the environment.
        unsafe { std::env::set_var(THREADS, most.to_string()) };
    }
}
