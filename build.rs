fn main() {
    println!("cargo:rerun-if-changed=assets/settings/dist/index.html");
    if !std::path::Path::new("assets/settings/dist/index.html").exists() {
        println!(
            "cargo:warning=WebUI assets missing (assets/settings/dist/index.html not found); run 'cd web && npm ci && npm run build' so /settings is served."
        );
    }
}
