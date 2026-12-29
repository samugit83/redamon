CREATE TABLE products (
  id integer PRIMARY KEY, name text NOT NULL, category text NOT NULL, brand text NOT NULL,
  material text NOT NULL, price numeric(8,2) NOT NULL, blurb text NOT NULL);
INSERT INTO products VALUES
 (1,'Larkfell two-person tent','tents','Fernlight','Ripstop nylon',214.00,'Pitches in four minutes and packs to the size of a loaf.'),
 (2,'Larkfell footprint','tents','Fernlight','Polyethylene',24.50,'A ground sheet cut to the Larkfell outline.'),
 (3,'Stagbeck family tent','tents','Oakmere','Cotton canvas',489.00,'Sleeps five, with a porch for wet boots.'),
 (4,'Hollin tarp','tents','Tarnside','Ripstop nylon',68.00,'Three metres square with sixteen tie points.'),
 (5,'Kestrel day pack 22L','packs','Tarnside','Recycled polyester',74.00,'A small pack with a wide mouth and a flat base.'),
 (6,'Kestrel trek pack 55L','packs','Tarnside','Recycled polyester',159.00,'Adjustable back and a separate lower section.'),
 (7,'Drover duffel','packs','Oakmere','Waxed cotton',118.00,'A travel bag that opens flat on the bed.'),
 (8,'Ember canister stove','stoves','Coldwell','Stainless steel',42.00,'Boils half a litre in three minutes.'),
 (9,'Ember windshield','stoves','Coldwell','Aluminium',14.00,'Folds around the Ember stove on gusty days.'),
 (10,'Hearthstone wood stove','stoves','Oakmere','Stainless steel',96.00,'Burns twigs and pine cones, no fuel to carry.'),
 (11,'Glimmer camp lamp','lamps','Fernlight','Aluminium',38.00,'Warm light, forty hours on one charge.'),
 (12,'Glimmer head lamp','lamps','Fernlight','Recycled polyester',29.00,'Three beams and a red reading light.'),
 (13,'Fellside storm lamp','lamps','Coldwell','Stainless steel',54.00,'An oil lamp with a glass chimney.'),
 (14,'Stagbeck picnic blanket','tents','Oakmere','Cotton canvas',46.00,'Waxed on one side, soft on the other.');
CREATE TABLE brands (name text PRIMARY KEY, town text NOT NULL, about text NOT NULL);
INSERT INTO brands VALUES
 ('Fernlight','Upper Sallow','Light tents and lamps from a workshop of nine people.'),
 ('Oakmere','Oakmere','Canvas goods, sewn in the same mill since 1931.'),
 ('Tarnside','Low Tarn','Packs and tarps for long walks.'),
 ('Coldwell','Coldwell Bridge','Stoves and lanterns made of steel.');
CREATE TABLE materials (name text PRIMARY KEY, origin text NOT NULL, about text NOT NULL);
INSERT INTO materials VALUES
 ('Ripstop nylon','woven','A thin cloth with a grid of thicker threads that stops a tear.'),
 ('Cotton canvas','woven','Heavy, breathes well and is easy to patch.'),
 ('Waxed cotton','woven','Canvas with a wax finish that is renewed once a year.'),
 ('Stainless steel','metal','Does not rust and keeps its shape on the fire.'),
 ('Aluminium','metal','Light, spreads heat fast.'),
 ('Recycled polyester','woven','Spun from bottles, dries quickly.'),
 ('Polyethylene','film','A cheap film for ground sheets.');
CREATE TABLE stock (id serial PRIMARY KEY, item text NOT NULL, store text NOT NULL, pieces integer NOT NULL);
INSERT INTO stock (item, store, pieces) VALUES
 ('Ember canister stove','Northgate',14),('Ember canister stove','Harbour Row',3),('Ember windshield','Northgate',22),
 ('Glimmer camp lamp','Northgate',9),('Glimmer camp lamp','Harbour Row',11),('Glimmer head lamp','Millbrook',17),
 ('Kestrel day pack 22L','Millbrook',6),('Kestrel trek pack 55L','Harbour Row',2),('Larkfell two-person tent','Northgate',4),
 ('Hollin tarp','Millbrook',8),('Fellside storm lamp','Harbour Row',5),('Drover duffel','Northgate',3);
CREATE TABLE spares (id serial PRIMARY KEY, item text NOT NULL, fits text NOT NULL, price numeric(8,2) NOT NULL);
INSERT INTO spares (item, fits, price) VALUES
 ('Tent pole section 8.5 mm','Larkfell',6.50),('Pole repair sleeve','Larkfell, Stagbeck',2.20),('Tent peg, pack of ten','all tents',9.00),
 ('Pack buckle 25 mm','Kestrel',1.80),('Pack hip belt','Kestrel 55L',19.00),('Stove gasket','Ember',1.20),
 ('Stove jet','Ember',4.40),('Lamp chimney','Fellside',11.00),('Lamp strap','Glimmer',3.60);
CREATE ROLE shopfront LOGIN PASSWORD 'shopfront-local';
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO shopfront;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO shopfront;
ALTER ROLE shopfront SET statement_timeout = '8s';
