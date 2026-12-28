# Azure Setup for GOAD-Light (Kerberoasting, AS-REP, SMB relay)

Why Azure (not AWS): your AWS account was on the restricted Free plan that blocked the
VMs. Azure's free account gives **$200 credit for 30 days** and lets you run normal VMs
within that credit, so the lab is effectively free. GOAD on Azure also uses live
marketplace images and browser `az login` — no access keys to copy around.

## Step 1 — Create the Azure free account (you do this)
1. Go to https://azure.microsoft.com/free
2. Sign in with a Microsoft account and complete sign-up. It asks for a phone number and
   a card **for identity verification only** — you are not charged while within the $200
   credit, and it does not auto-convert to paid without you agreeing.
3. You get: $200 credit for 30 days.

## Step 2 — Log in from WSL (you do this; I never see your password)
In a terminal:
```bash
wsl -d Ubuntu -u root
az login --use-device-code
```
It prints a code + URL. Open the URL in your browser, enter the code, sign in. When it
lists your subscription, you're done. Tell me and I take over from here.

## Step 3 — What I do once you're logged in
- Point GOAD at your subscription, set the region, and **lock the network to your public
  IP only** (the lab is deliberately vulnerable — it must not be open to the internet).
- Deploy GOAD-Light: 2 domain controllers + 1 member server (SRV02) + a Linux jumpbox
  that runs all the provisioning in the cloud.
- Verify the three attacks are ready:
  - **Kerberoasting** — ships with SPN accounts (`sansa.stark`, `jon.snow`, `sql_svc`)
  - **AS-REP roasting** — I set an account to not require pre-auth
  - **SMB relay** — SRV02 is the relay target (SMB signing off)

## Heads-up: vCPU quota
GOAD-Light is ~4 VMs (~8 vCPUs). Some new Azure subscriptions start with a low regional
vCPU quota. If the deploy fails with a quota error, the fix is free:
- In the portal: **Subscriptions → Usage + quotas → request increase** for the VM family
  (e.g. "Standard BS Family vCPUs") in your region, **or**
- Upgrade the free account to **Pay-As-You-Go** — this keeps your $200 credit but raises
  the default quota. I'll tell you exactly which if we hit it.

## Cost reminder
Running cost ≈ **$0.30/hour**, covered by the $200 credit. Still, **destroy the lab after
each session** (`./goad.sh -t destroy -l GOAD-Light -p azure`) so credit isn't burned
while idle.
