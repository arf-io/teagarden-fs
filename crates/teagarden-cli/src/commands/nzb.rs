use anyhow::Result;

use teagarden_nzb::{NzbConfig, NzbDocument, NzbDownloader};

#[allow(clippy::too_many_arguments)]
pub async fn download(
    nzb_file: &str,
    server: &str,
    port: u16,
    ssl: bool,
    username: Option<&str>,
    password: Option<&str>,
    connections: u8,
    output_dir: &str,
    dry_run: bool,
) -> Result<()> {
    let xml = std::fs::read_to_string(nzb_file)
        .map_err(|e| anyhow::anyhow!("cannot read '{nzb_file}': {e}"))?;

    let doc = NzbDocument::parse(&xml).map_err(|e| anyhow::anyhow!("NZB parse error: {e}"))?;

    let title = doc.title().unwrap_or("<untitled>");
    println!("NZB: {title}");
    println!("  Files:   {}", doc.file_count());
    println!("  Total:   {} MB", doc.total_bytes() / 1_000_000);

    if let Some(pw) = doc.password() {
        println!("  Password required ({})", "*".repeat(pw.len().min(8)));
    }

    let config = NzbConfig {
        server: server.to_string(),
        port,
        ssl,
        username: username.map(str::to_string),
        password: password.map(str::to_string),
        connections,
        output_dir: output_dir.into(),
    };

    let downloader = NzbDownloader::new(config);
    downloader
        .validate(&doc)
        .map_err(|e| anyhow::anyhow!("validation failed: {e}"))?;

    if dry_run {
        let plan = downloader.plan(&doc);
        println!("\nDry run — {} NNTP commands planned:", plan.len());
        for cmd in plan.iter().take(10) {
            println!("  {cmd}");
        }
        if plan.len() > 10 {
            println!("  ... ({} more)", plan.len() - 10);
        }
        return Ok(());
    }

    println!("\nDownloading to: {output_dir}");
    println!(
        "Server: {}:{} (ssl={ssl}, connections={connections})",
        server, port
    );

    let mut last_file = String::new();
    let written = downloader
        .execute(
            &doc,
            Some(&mut |progress| {
                if progress.current_file != last_file {
                    last_file = progress.current_file.clone();
                    println!("  Downloading: {}", progress.current_file);
                }
                if progress.segments_done % 10 == 0
                    || progress.segments_done == progress.segments_total
                {
                    let pct = progress.downloaded_bytes * 100 / progress.total_bytes.max(1);
                    println!(
                        "  [{}/{}] {}%",
                        progress.segments_done, progress.segments_total, pct
                    );
                }
            }),
        )
        .map_err(|e| anyhow::anyhow!("download failed: {e}"))?;

    println!("\nDownloaded {} file(s):", written.len());
    for path in &written {
        println!("  {}", path.display());
    }
    Ok(())
}
