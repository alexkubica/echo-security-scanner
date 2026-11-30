# Oracle Cloud demo deployment

Run the existing API, Trivy worker and PostgreSQL on one Ubuntu ARM VM. Caddy provides HTTPS. This is an optional interview demo; the assignment's local setup remains in the [README](../README.md).

Deployment status: the configuration passed local ARM verification, including all ten scans and HTTPS. Oracle signup was rejected, so no VM or public deployment was created. These instructions remain available for an account that can provision Always Free resources.

## 1. Create the free VM

Complete [Oracle Free Tier signup](https://signup.cloud.oracle.com/), including identity/card verification. Keep the account on Free Tier and choose the home region carefully: it cannot be changed later.

In **Compute → Instances → Create instance**, use:

| Setting      | Value                                                             |
| ------------ | ----------------------------------------------------------------- |
| Name         | `echo-scanner`                                                    |
| Image        | Canonical Ubuntu 24.04, ARM/aarch64, Always Free eligible         |
| Shape        | `VM.Standard.A1.Flex`                                             |
| CPU / memory | 2 OCPUs / 12 GB RAM                                               |
| Boot volume  | 50 GB, default performance                                        |
| Network      | Public subnet, internet gateway and public IPv4 address           |
| SSH key      | A dedicated public SSH key; keep the private key on your computer |

Check the Console's Always Free eligibility and tenancy limits before creating the VM. The current allowance is 1,500 OCPU-hours and 9,000 GB-hours monthly across A1 instances, plus 200 GB of combined boot/block volumes. Do not use a paid shape, extra trial-funded capacity, or optional paid services to work around unavailable capacity. If A1 is unavailable, try another availability domain in the home region or retry later. [Oracle limits](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm)

For the public subnet/security group, allow stateful inbound TCP **22 from your current public IP/32**, and **80 and 443 from 0.0.0.0/0**. Retain the normal outbound access for registries, package downloads and DNS. PostgreSQL, the API's internal port and pgAdmin have no cloud host port mappings. Review both the OCI security rules and the VM firewall; do not flush firewall rules or expose the Docker socket. See [Oracle's instance tutorial](https://docs.oracle.com/en-us/iaas/Content/Compute/tutorials/first-linux-instance/overview.htm).

Connect from your computer, replacing both placeholders:

```sh
chmod 600 /path/to/echo-oracle-key
ssh -i /path/to/echo-oracle-key ubuntu@VM_PUBLIC_IPV4
```

## 2. Install Docker on the VM

Follow [Docker's Ubuntu apt-repository instructions](https://docs.docker.com/engine/install/ubuntu/#install-using-the-apt-repository) to install Docker Engine, Buildx and the Compose plugin. Use a recent Compose version supporting `!reset` (2.24 or newer). Keep using `sudo docker` so no extra user needs Docker privileges.

```sh
sudo apt-get update
sudo apt-get install -y git openssl
sudo systemctl enable --now docker
sudo docker version
sudo docker compose version
uname -m # aarch64
```

## 3. Configure and start

The repository is public; the VM does not need GitHub credentials:

```sh
git clone https://github.com/alexkubica/echo-security-scanner.git
cd echo-security-scanner
umask 077
cp .env.cloud.example .env.cloud
openssl rand -hex 32
nano .env.cloud
```

Paste the generated value into `POSTGRES_PASSWORD`. Set `PUBLIC_HOST` to a hostname whose DNS A record points at the VM. Without a domain, `echo.<VM_PUBLIC_IPV4>.sslip.io` resolves to the embedded IP automatically; replace the placeholder with the actual address. This depends on the third-party DNS service and certificate issuance limits. [sslip.io DNS and TLS](https://sslip.io/)

Do not commit `.env.cloud`. The password initializes a **new** PostgreSQL volume; editing it later does not rotate an existing database password. This cloud project uses separate named volumes from local development.

Define this convenience function in the VM shell (repeat it in new shell sessions):

```sh
dc() {
  sudo docker compose --project-name echo-cloud --env-file .env.cloud \
    -f compose.yaml -f compose.cloud.yaml "$@"
}
dc config --quiet
dc up --build -d --wait
dc ps
dc logs --tail=80 worker proxy
```

Only Caddy publishes ports, on 80/443. It obtains and renews a certificate automatically once DNS and ingress are working. The default HTTP listener redirects to HTTPS. Keep `caddy-data` so certificates survive restarts. [Caddy HTTPS](https://caddyserver.com/docs/automatic-https)

API, worker, PostgreSQL and Caddy restart after failures and VM reboots. Migrations run before initial API/worker startup. Cloud startup excludes pgAdmin; use the database container's CLI for administration. Logs rotate at 10 MB per file, three files per service. The API exposes the assignment's public-image results without authentication.

The worker still scans the ten assigned images every 15 minutes, targeting `linux/amd64` even though the VM itself is ARM. The first pass can take several minutes while Trivy downloads its databases and image layers.

## 4. Verify the deployment

From your computer, use the configured hostname:

```sh
curl --fail-with-body https://YOUR_HOST/health
curl --fail-with-body https://YOUR_HOST/api/images
curl --fail-with-body 'https://YOUR_HOST/api/cves?severity=HIGH&limit=5'
```

Open `https://YOUR_HOST/docs/` for Swagger. Set Postman's `baseUrl` to `https://YOUR_HOST`. Verify that all ten images eventually have a successful scan, then verify a second scheduled scan and a VM reboot. A healthy API alone does not prove the scanner has completed its work.

If HTTPS fails, check `dc logs proxy`, hostname resolution, the public subnet's internet route, and both OCI/host firewall rules. Certificate issuance can fail temporarily because of DNS propagation or CA rate limits. Do not bypass browser certificate warnings.

## Updates, database access and backups

Run from the repository directory on the VM, with `dc` defined above:

```sh
git pull --ff-only
dc build
dc stop api worker
dc run --rm migrate
dc up -d --wait
```

If migration fails, inspect its error before restarting the application. The schema and application should be updated together. Take a backup before schema changes:

```sh
mkdir -p work/backups
chmod 700 work/backups
dc exec -T db pg_dump -U scanner -d scanner -Fc > work/backups/scanner.dump
chmod 600 work/backups/scanner.dump
dc exec db psql -U scanner -d scanner
df -h
sudo docker system df
```

Copy backups off the VM with `scp`; a dump on the same VM does not protect against VM loss. In `psql`, `\dt` lists tables and `\q` exits. Avoid `down --volumes`, which deletes scan data and certificates. To pause the demo while keeping data, use `dc stop`.

Always Free has no uptime SLA. Oracle may reclaim idle VMs and capacity may be unavailable when recreating one. Keep the local demo and repository usable independently of hosting. The VM's public IP may change if the instance is replaced; update the hostname accordingly.
