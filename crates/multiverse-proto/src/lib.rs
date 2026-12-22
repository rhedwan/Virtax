pub mod virtax {
    pub mod init {
        tonic::include_proto!("virtax.init");
    }
}

pub mod multiverse {
    pub mod agent {
        pub mod v1 {
            tonic::include_proto!("multiverse.agent.v1");
        }
    }
}
