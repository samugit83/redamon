CREATE TABLE suppliers (code VARCHAR(10) PRIMARY KEY, name VARCHAR(80), town VARCHAR(60), terms VARCHAR(80), rating INT);
INSERT INTO suppliers VALUES
 ('SUP-011','Hesketh Bearings','Stonely','30 days',4),('SUP-014','Pratley Hydraulics','Upper Marsh','14 days, 2 percent',5),
 ('SUP-019','Corbin Fasteners','Stonely','30 days',3),('SUP-022','Wexcombe Seals','Long Wexcombe','45 days',4),
 ('SUP-027','Ashdale Castings','Ashdale','60 days',2),('SUP-031','Tern and Daughter','Ternmouth','on delivery',5);
CREATE TABLE depots (code VARCHAR(10) PRIMARY KEY, name VARCHAR(80), town VARCHAR(60), bays INT);
INSERT INTO depots VALUES
 ('DEP-01','Main store','Brackmoor',14),('DEP-02','Pump store','Brackmoor',6),('DEP-03','North yard','Ashdale',9),('DEP-05','Quay store','Ternmouth',4);
CREATE TABLE stock (part VARCHAR(10) PRIMARY KEY, name VARCHAR(80), depot VARCHAR(10), pieces INT);
INSERT INTO stock VALUES
 ('BR-1001','Ball bearing 6204','DEP-01',340),('BR-1002','Ball bearing 6205','DEP-01',212),('HY-2003','Hydraulic hose 3/8','DEP-02',58),
 ('HY-2010','Gear pump GP-4','DEP-02',7),('FA-3001','Hex bolt M8 x 40','DEP-01',5200),('SE-4002','Shaft seal 35 x 52','DEP-03',96),
 ('CA-5001','Bracket casting B7','DEP-05',31);
CREATE TABLE quarters (label VARCHAR(8) PRIMARY KEY, orders INT, pieces INT, amount DECIMAL(12,2));
INSERT INTO quarters VALUES ('2024-Q1',412,18220,90310.50),('2024-Q2',398,17105,84950.00),('2024-Q3',377,16890,81277.25),
 ('2024-Q4',451,21040,102818.75),('2025-Q1',420,18911,95604.00);
CREATE USER clerk PASSWORD 'clerk-local';
GRANT SELECT ON suppliers TO clerk;
GRANT SELECT ON depots TO clerk;
GRANT SELECT ON stock TO clerk;
GRANT SELECT ON quarters TO clerk;
