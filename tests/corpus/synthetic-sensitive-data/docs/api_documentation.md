# Customer Portal API Documentation

**Version:** 2.1.0
**Author:** Sarah O'Connor <sarah@sampledatasettest-exampleco.co.uk>
**Last updated:** 2026-01-15

## Overview

The Customer Portal API provides programmatic access to customer account management,
order processing, and reporting functionality. This document covers authentication,
available endpoints, request/response formats, and error handling.

The API is maintained by the platform team. For access requests, contact Pieter van der Berg
or reach the team at platform@sampledatasettest-exampleco.nl.

## Authentication

All API requests require a bearer token in the `Authorization` header.

```bash
export API_KEY=your-api-key-here
curl -H "Authorization: Bearer ${API_KEY}" https://api.staging.sampledatasettest-exampleco.nl/v2/users
```

Tokens are issued by the identity team. Contact James Wilson at james@sampledatasettest-exampleco.co.uk
for token provisioning.

## Base URLs

| Environment | URL |
|-------------|-----|
| Staging     | `https://api.staging.sampledatasettest-exampleco.nl/v2` |
| Production  | `https://api.sampledatasettest-exampleco.nl/v2` |

## Endpoints

### GET /users/{id}

Returns a user record by ID.

**Response example:**

```json
{
  "id": "usr_001",
  "name": "Mei-Ling Chen",
  "email": "mei.chen@example.org",
  "phone": "+8613987654321",
  "created_at": "2025-06-01T09:00:00Z"
}
```

### GET /orders

Returns a paginated list of orders.

**Query parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `page` | integer | Page number (default: 1) |
| `per_page` | integer | Results per page (max: 100) |
| `status` | string | Filter by order status |

### POST /orders

Creates a new order. The `customer_id` must reference an existing customer.

**Request body:**

```json
{
  "customer_id": "usr_001",
  "product_id": "PROD-ABC-123",
  "quantity": 2
}
```

## Error Handling

All errors return a standard error envelope:

```json
{
  "error": "not_found",
  "message": "Customer usr_999 does not exist",
  "request_id": "req_abc123xyz"
}
```

## Support

For API issues, contact the platform team at platform@sampledatasettest-exampleco.nl.
For account management, contact Annelies Bakker-de Groot at annelies@sampledatasettest-exampleco.nl.
For billing questions, contact Mary-Jane Thompson at maryjane@example.org.
