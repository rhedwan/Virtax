fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto");
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(
            &[
                "proto/virtax/init/guest.proto",
                "proto/multiverse/agent/v1/agent.proto",
            ],
            &["proto"],
        )?;
    Ok(())
}
