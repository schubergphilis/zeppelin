Return-Path: <p.vanderberg@sampledatasettest-exampleco.nl>
Delivered-To: jan.devries@sampledatasettest-exampleco.nl
Received: from mail.internal.corp (mail.internal.corp [10.5.6.7])
        by mail.sampledatasettest-exampleco.nl (Postfix) with ESMTPS id A1B2C3D4E5F6
        for <jan.devries@sampledatasettest-exampleco.nl>; Wed, 15 Jan 2026 14:32:00 +0100 (CET)
From: "Pieter van der Berg" <p.vanderberg@sampledatasettest-exampleco.nl>
To: "Jan de Vries" <jan.devries@sampledatasettest-exampleco.nl>
Subject: FWD: URGENT - productie database credentials in error log
Date: Wed, 15 Jan 2026 14:31:58 +0100
Message-ID: <20260115143158.A1B2C3D4@mail.sampledatasettest-exampleco.nl>
MIME-Version: 1.0
Content-Type: text/plain; charset="UTF-8"
Content-Transfer-Encoding: 8bit
X-Spam-Status: No, score=-2.1
X-Priority: 1 (Highest)

Jan,

Kun je hier zo snel mogelijk naar kijken? De monitoring alert hieronder bevat
plaintext credentials die in het error log zijn beland — dat moet niet kunnen.

Klant is James Wilson (j.wilson@sampledatasettest-exampleco.nl), hij belde net over de foutmelding.

Pieter

---------- Forwarded message ----------
From: monitoring@sampledatasettest-exampleco.nl
To: p.vanderberg@sampledatasettest-exampleco.nl
Date: Wed, 15 Jan 2026 13:45:22 +0100
Subject: [CRITICAL] Database connection pool exhausted — production

Environment:  production
Host:         db-prod.internal.corp (10.2.3.4)
AWS Account:  123456789012
Region:       eu-west-1

Error:
  [2026-01-15 13:45:19] CRITICAL: max_connections exceeded
  Last successful connection string logged by application:
  postgresql://app_user:xK9mP2nL5qR8vW@10.2.3.4:5432/production_db

  Deploy token active at time of incident:
  ghp_xK9mP2nL5qR8vWaBcDeFgHiJkLmNoPqRsTuV

  Stripe webhook callback failed:
  sk_live_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX

Affected session:
  Customer name:   James Wilson
  Customer email:  j.wilson@sampledatasettest-acmemail.com
  Customer phone:  +441614960123
  Order ref:       ORD-2026-0007
  Session IP:      192.168.1.50

Triggered by deploy initiated by: Annelies Bakker-de Groot <a.bakker-degroot@sampledatasettest-exampleco.nl>

--
Exampleco Nederland BV Monitoring | platform@sampledatasettest-exampleco.nl
Alert ID: MON-2026-0047
