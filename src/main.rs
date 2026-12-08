slint::slint! {
    export component AppWindow inherits Window {
        title: "KryptoKrabby";
        width: 800px;
        height: 600px;
        Text {
            text: "Hallo aus KryptoKrabby!";
            font-size: 24px;
            horizontal-alignment: center;
            vertical-alignment: center;
        }
    }
}

fn main() {
    let ui = AppWindow::new().unwrap();
    ui.run().unwrap();
}
