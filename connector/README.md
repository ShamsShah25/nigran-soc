# Connect Wazuh to Nigran

You need a Wazuh server, at least one agent, and an admin account on your Nigran site.

> Tested against a stand-in that follows Wazuh's documentation, not yet against a live server. If something here doesn't match your version, please open an issue.

## 1. Install Wazuh

Wazuh's all-in-one install for up to 25 agents needs a 64-bit Linux server with 4 CPU cores, 8 GB of RAM and 120 GB of disk. Follow the [official quickstart](https://documentation.wazuh.com/current/quickstart.html), which always has the current commands. It can't run on Vercel.

Then add agents from the Wazuh dashboard: **Agents management > Summary > Deploy new agent**. It gives you the command for each Windows or Linux machine. Agents must reach the server on port 1517.

## 2. Create two read-only accounts

**Indexer account.** On the Wazuh server, run these as an indexer admin. Pick your own password:

```bash
CA=/etc/wazuh-indexer/ca/root-ca.pem
API=https://localhost:9200/_plugins/_security/api

curl --cacert $CA -u admin -X PUT $API/roles/nigran-read -H 'Content-Type: application/json' -d '{
  "description": "Read-only access for Nigran",
  "cluster_permissions": ["cluster:monitor/main", "indices:data/read/scroll", "indices:data/read/scroll/clear"],
  "index_permissions": [{ "index_patterns": ["wazuh-findings-v5-*", "wazuh-alerts-4.x-*", "wazuh-states-vulnerabilities*"], "allowed_actions": ["read"] }]
}'
curl --cacert $CA -u admin -X PUT $API/internalusers/nigran-read -H 'Content-Type: application/json' -d '{"password": "YOUR-PASSWORD"}'
curl --cacert $CA -u admin -X PUT $API/rolesmapping/nigran-read -H 'Content-Type: application/json' -d '{"users": ["nigran-read"]}'
```

**Manager API account.** In the Wazuh dashboard, open the Wazuh API's security settings, create a user called `nigran-read` and give it only the built-in `agents_readonly` role.

## 3. Install the connector

Copy this folder to the Wazuh server, then:

```bash
sudo mkdir -p /opt/nigran-connector /etc/nigran-connector
sudo cp nigran_connector.py /opt/nigran-connector/
sudo cp nigran-connector.service /etc/systemd/system/

# The connector needs only the public CA certificates. These are Wazuh 5's locations.
sudo install -m 644 /etc/wazuh-indexer/ca/root-ca.pem /etc/nigran-connector/indexer-ca.pem
sudo install -m 644 /etc/wazuh-manager/export/ca.pem /etc/nigran-connector/manager-ca.pem

sudo install -m 600 nigran-connector.env.example /etc/nigran-connector.env
sudo nano /etc/nigran-connector.env
```

In Nigran, open **Settings > Collectors > Add collector** and paste the token into that file.

## 4. Start it

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now nigran-connector
sudo journalctl -u nigran-connector -f
```

`Sent 2 agents, 15 findings, 1 vulnerabilities` means it works. The line at the top of the Nigran site changes to "Wazuh connected".

## 5. Prove it with a real event

On a **test machine you own** that runs an agent, fail an SSH sign-in on purpose about six times:

```bash
ssh nobody-here@localhost
```

Within a minute or so, **Alerts** should show Wazuh's low findings and Nigran's "Brute-force sign-in attempts".

## When something is wrong

| Message | Meaning |
| --- | --- |
| `certificate verify failed` | The CA file is wrong, or the address isn't a name in the certificate. Try `https://localhost:9200` or the server's own host name |
| `the Wazuh indexer answered 401` or `403` | Wrong password, or the role mapping is missing |
| `Nigran answered 401` | The token is wrong or revoked |
| `Sent 0 findings` | Check that the Wazuh dashboard shows findings. In Wazuh 5 a rule only works once a detector includes it |

The connector retries by itself and waits longer after each failure. If you set `INDEX_PATTERN`, it reads that index instead of choosing by Wazuh version.
