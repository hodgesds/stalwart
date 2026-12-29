// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    Error, Result, UserInput,
    config::{Tenant, identifier},
    store::Record,
};
use serde_json::{Value, json};
use std::time::Duration;

#[derive(Clone)]
pub struct Upstream {
    client: reqwest::Client,
}
impl Upstream {
    pub fn new() -> anyhow::Result<Self> {
        Ok(Self {
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(2))
                .timeout(Duration::from_secs(5))
                .pool_idle_timeout(Duration::from_secs(10))
                .user_agent("stalwart-community-provisioning/0.1")
                .build()?,
        })
    }
    async fn call(&self, tenant: &Tenant, method: &str, mut args: Value) -> Result<Value> {
        args["accountId"] = json!(tenant.account_id);
        let mut response = self.client.post(&tenant.endpoint).bearer_auth(&tenant.admin_bearer)
            .json(&json!({"using":["urn:ietf:params:jmap:core","urn:stalwart:jmap"],"methodCalls":[[method,args,"provision"]]}))
            .send().await.map_err(|_| Error::upstream())?;
        if !response.status().is_success()
            || response.content_length().is_some_and(|size| size > 65536)
        {
            return Err(Error::upstream());
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Error::upstream())? {
            if body.len() + chunk.len() > 65536 {
                return Err(Error::upstream());
            }
            body.extend_from_slice(&chunk);
        }
        let value: Value = serde_json::from_slice(&body).map_err(|_| Error::upstream())?;
        let responses = value["methodResponses"]
            .as_array()
            .filter(|items| items.len() == 1)
            .ok_or_else(Error::upstream)?;
        let response = &responses[0];
        if response[0] != method
            || response[2] != "provision"
            || response[1]["accountId"] != tenant.account_id
        {
            return Err(Error::upstream());
        }
        Ok(response[1].clone())
    }
    pub async fn verify_domain(&self, tenant: &Tenant) -> Result<()> {
        let value = self
            .call(
                tenant,
                "x:Domain/get",
                json!({"ids":[tenant.domain_id],"properties":["id","name"]}),
            )
            .await?;
        let list = value["list"]
            .as_array()
            .filter(|items| items.len() == 1)
            .ok_or_else(Error::upstream)?;
        if list[0]["id"] != tenant.domain_id
            || !list[0]["name"].as_str().is_some_and(|name| {
                name.is_ascii() && name.to_ascii_lowercase() == tenant.email_domain
            })
        {
            return Err(Error::upstream());
        }
        Ok(())
    }
    async fn get(&self, tenant: &Tenant, id: &str) -> Result<Value> {
        let value = self.call(tenant,"x:Account/get",json!({"ids":[id],"properties":["id","@type","domainId","name","description","roles"]})).await?;
        let list = value["list"]
            .as_array()
            .filter(|list| list.len() == 1)
            .ok_or_else(Error::upstream)?;
        if list[0]["id"] != id {
            return Err(Error::upstream());
        }
        Ok(list[0].clone())
    }
    async fn named(&self, tenant: &Tenant, input: &UserInput) -> Result<Option<String>> {
        let local = input.user_name.split_once('@').ok_or_else(Error::bad)?.0;
        let value = self.call(tenant,"x:Account/query",json!({"filter":{"operator":"AND","conditions":[{"name":local},{"domainId":tenant.domain_id}]},"position":0,"limit":2,"calculateTotal":true})).await?;
        let ids = value["ids"]
            .as_array()
            .filter(|ids| ids.len() <= 2)
            .ok_or_else(Error::upstream)?;
        if ids.len() > 1 || value["total"].as_u64().is_some_and(|total| total > 1) {
            return Err(Error::conflict());
        }
        ids.first()
            .map(|id| {
                id.as_str()
                    .filter(|id| identifier(id))
                    .map(str::to_owned)
                    .ok_or_else(Error::upstream)
            })
            .transpose()
    }
    pub async fn reconcile(&self, tenant: &Tenant, record: &Record) -> Result<String> {
        let marker = format!("scim-managed:{}:{}\n", tenant.id, record.id);
        let remote_id = if let Some(id) = &record.remote_id {
            Some(id.clone())
        } else {
            self.named(tenant, &record.desired).await?
        };
        let description = format!(
            "{}{}",
            marker,
            record.desired.display_name.as_deref().unwrap_or_default()
        );
        let local = record
            .desired
            .user_name
            .split_once('@')
            .ok_or_else(Error::bad)?
            .0;
        // Only configured quota keys and provisioning profile fields are owned.
        // Credentials, aliases and unmanaged quota keys remain untouched.
        let permissions = if record.desired.active {
            json!({"@type":"Inherit"})
        } else {
            json!({"@type":"Merge","enabledPermissions":{},"disabledPermissions":{"authenticate":true}})
        };
        if let Some(id) = remote_id {
            let current = self.get(tenant, &id).await?;
            if current["@type"] != "User"
                || current["domainId"] != tenant.domain_id
                || current["roles"]["@type"] != "User"
                || !current["description"]
                    .as_str()
                    .is_some_and(|value| value.starts_with(&marker))
            {
                return Err(Error::conflict());
            }
            let mut patch =
                json!({"name":local,"description":description,"permissions":permissions});
            for (key, value) in &tenant.account_quotas {
                patch[format!("quotas/{key}")] = json!(value);
            }
            let mut updates = serde_json::Map::new();
            updates.insert(id.clone(), patch);
            self.verify_domain(tenant).await?;
            let reply = self
                .call(tenant, "x:Account/set", json!({"update":updates}))
                .await?;
            if !reply["updated"]
                .as_object()
                .is_some_and(|map| map.contains_key(&id))
                || reply["notUpdated"]
                    .as_object()
                    .is_some_and(|map| !map.is_empty())
            {
                return Err(Error::upstream());
            }
            Ok(id)
        } else {
            let mut value = json!({"@type":"User","name":local,"domainId":tenant.domain_id,"description":description,"roles":{"@type":"User"},"permissions":permissions,"credentials":{}});
            if !tenant.account_quotas.is_empty() {
                value["quotas"] = json!(tenant.account_quotas);
            }
            self.verify_domain(tenant).await?;
            let reply = self
                .call(tenant, "x:Account/set", json!({"create":{"managed":value}}))
                .await?;
            let id = reply["created"]["managed"]["id"]
                .as_str()
                .filter(|id| identifier(id))
                .ok_or_else(Error::upstream)?;
            Ok(id.to_owned())
        }
    }
}
