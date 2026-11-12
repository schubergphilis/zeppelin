-- PostgreSQL dump of production database
-- Generated 2026-01-15
-- WARNING: Contains synthetic PII for testing purposes only

CREATE TABLE customers (
    id SERIAL PRIMARY KEY,
    bsn VARCHAR(9),
    first_name VARCHAR(50),
    last_name VARCHAR(100),
    email VARCHAR(100),
    phone VARCHAR(20),
    iban VARCHAR(34),
    address VARCHAR(200),
    city VARCHAR(100),
    postcode VARCHAR(10),
    date_of_birth DATE
);

CREATE TABLE orders (
    id SERIAL PRIMARY KEY,
    customer_id INTEGER REFERENCES customers(id),
    product_id VARCHAR(50),
    quantity INTEGER,
    total_amount DECIMAL(10,2),
    status VARCHAR(20),
    created_at TIMESTAMP
);

INSERT INTO customers VALUES (1, '999990019', 'Jan', 'de Vries', 'jandevries@sampledatasettest-acmemail.nl', '+31636645678', 'NL91ABNA0417164300', 'Voorbeeldgracht 123', 'Amsterdam', '1017 SA', '1980-03-15');
INSERT INTO customers VALUES (2, '999990068', 'Sarah', 'O''Connor', 'sarah@sampledatasettest-exampleco.co.uk', '+442079460123', 'GB29NWBK60161331926819', '42 High Street', 'London', 'SW1A 1AK', '1985-07-22');
INSERT INTO customers VALUES (3, '999999999', 'Test', 'User', 'test@example.com', '+31600000000', NULL, NULL, NULL, NULL, NULL);
INSERT INTO customers VALUES (4, NULL, 'Stefan', 'Nikolic', 'stefan.nikolic@example.org', '+381611234567', NULL, 'Primerna 23', 'Belgrade', NULL, '1988-05-19');
INSERT INTO customers VALUES (5, NULL, 'Dmitry', 'Petrov', 'dmitry.petrov@example.org', '+74951234567', NULL, 'Primernaya 12', 'Moscow', NULL, '1975-09-03');

-- Non-PII business table (should have no personal data findings)
INSERT INTO orders VALUES (1001, 1, 'PROD-ABC-123', 2, 49.99, 'COMPLETED', '2026-01-10 14:30:00');
INSERT INTO orders VALUES (1002, 2, 'PROD-XYZ-456', 1, 129.00, 'PENDING', '2026-01-12 09:15:00');
