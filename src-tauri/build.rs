use std::fs;
use std::path::Path;

fn main() {
    let is_release = std::env::var("PROFILE").as_deref() == Ok("release");
    if !is_release {
        let dist_dir = Path::new("../dist");
        if !dist_dir.exists() {
            let _ = fs::create_dir_all(dist_dir);
        }
        let index_html = dist_dir.join("index.html");
        if !index_html.exists() {
            let _ = fs::write(
                &index_html,
                "<!doctype html><html><head><meta charset=\"utf-8\"><title>LinMove</title></head><body></body></html>\n",
            );
        }
    }
    tauri_build::build();
}
