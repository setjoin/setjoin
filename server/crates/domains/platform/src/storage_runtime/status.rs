//! Read the complete master and bucket inventory before reporting availability.
//! Both SeaweedFS topology shapes project to the same administrative API.
use super::StorageRuntime;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Cluster {
    is_leader: bool,
    leader: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Directory {
    version: String,
    topology: Topology,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Topology {
    Current(Centers),
    Legacy(BTreeMap<String, Center>),
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Center {
    Group(Centers),
    Racks(BTreeMap<String, Nodes>),
}
#[derive(Deserialize)]
struct Centers {
    #[serde(rename = "DataCenters")]
    centers: Vec<DataCenter>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DataCenter {
    id: String,
    #[serde(default)]
    racks: Vec<Rack>,
}
#[derive(Deserialize)]
struct Rack {
    #[serde(rename = "Id")]
    id: String,
    #[serde(flatten)]
    nodes: Nodes,
}
#[derive(Deserialize)]
struct Nodes {
    #[serde(rename = "DataNodes")]
    nodes: Vec<Node>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Node {
    url: String,
    volumes: Volumes,
    free: serde_json::Number,
    max: serde_json::Number,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Volumes {
    Count(u64),
    Entries(Vec<serde::de::IgnoredAny>),
}

#[derive(Default)]
struct Inventory {
    topology: Vec<Value>,
    volumes: Vec<Value>,
}

impl Inventory {
    fn add_center(&mut self, name: String, racks: impl IntoIterator<Item = (String, Nodes)>) {
        let mut groups = vec![];
        for (rack, Nodes { nodes }) in racks {
            groups.push(json!({"name":rack,"nodes":nodes.len()}));
            for node in nodes {
                let count = match node.volumes {
                    Volumes::Entries(entries) => entries.len() as u64,
                    Volumes::Count(n) => n,
                };
                self.volumes
                    .push(json!({"url":node.url,"volumes":count,"free":node.free,"max":node.max}));
            }
        }
        self.topology.push(json!({"name":name,"racks":groups}));
    }

    fn add_group(&mut self, group: Centers) {
        for center in group.centers {
            self.add_center(center.id, center.racks.into_iter().map(|r| (r.id, r.nodes)));
        }
    }
}

impl StorageRuntime {
    async fn seaweed<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T, String> {
        let response = self
            .http
            .get(format!("{}{path}", self.master))
            .send()
            .await
            .map_err(|_| "storage master unavailable")?;
        if !response.status().is_success() {
            return Err(format!(
                "storage master returned HTTP {}",
                response.status()
            ));
        }
        response
            .json()
            .await
            .map_err(|_| "invalid storage master document".into())
    }

    pub async fn status(&self) -> Result<String, String> {
        let cluster: Cluster = self.seaweed("/cluster/status").await?;
        let directory: Directory = self.seaweed("/dir/status").await?;
        let buckets = self.objects.bucket_count().await?;
        let mut inventory = Inventory::default();
        match directory.topology {
            Topology::Current(centers) => inventory.add_group(centers),
            Topology::Legacy(entries) => {
                for (name, entry) in entries {
                    match entry {
                        Center::Group(centers) => inventory.add_group(centers),
                        Center::Racks(racks) => inventory.add_center(name, racks),
                    }
                }
            }
        }
        let response = json!({
            "mode":"distributed","version":directory.version,
            "isLeader":cluster.is_leader,"leader":cluster.leader,
            "buckets":{"count":buckets},
            "topology":(!inventory.topology.is_empty()).then_some(inventory.topology),
            "volumes":(!inventory.volumes.is_empty()).then_some(inventory.volumes),
        });
        Ok(format!("{response}\n"))
    }
}
