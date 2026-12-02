// 將圖示與版本資訊嵌入 Windows exe
fn main() {
    println!("cargo:rerun-if-changed=assets/app.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/app.ico")
            .set("FileDescription", "EdgeScout 邊緣裝置偵察器")
            .set("ProductName", "EdgeScout")
            .set_language(0x0404); // 繁體中文（台灣）
        if let Err(e) = res.compile() {
            println!("cargo:warning=無法嵌入圖示：{e}");
        }
    }
}
