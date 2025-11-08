use reqwest::{Client, Proxy};
use std::time::Duration;
use tokio;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut builder = Client::builder().timeout(Duration::from_secs(15));
    builder = builder.proxy(Proxy::all("http://127.0.0.1:8080")?);
    let client = builder.build()?;

    let url = "https://localhost:3000/Localhost";

    let form = [("username", "alice"), ("password", "secret")];
    let resp = client.post(url)
        .form(&form)
        .send()
        .await?; 

    println!("Status: {}", resp.status());
    let text = resp.text().await?; 
    println!("Body: {}", &text[..text.len().min(500)]); 

    Ok(())
}