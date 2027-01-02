CREATE DATABASE portal CHARACTER SET utf8mb4;
USE portal;
CREATE TABLE documents (number varchar(12) PRIMARY KEY, title varchar(120) NOT NULL, owner varchar(60) NOT NULL, issued date NOT NULL);
INSERT INTO documents VALUES
 ('P-001','Working hours and breaks','Finance','2023-01-09'),('P-004','Travel and expenses','Finance','2024-02-01'),
 ('P-007','Use of company cars','Logistics','2022-06-20'),('P-011','Visitors on site','Service desk','2023-09-12'),
 ('P-012','Keys and badges','Service desk','2024-05-06'),('P-015','Handling of paint and thinner','Assembly','2024-11-18'),
 ('P-018','Drawing numbers','Design','2021-03-15'),('P-021','Returned pumps','Assembly','2025-01-27'),
 ('P-023','Goods receipt at the gates','Logistics','2024-08-05'),('P-026','Working from home','Finance','2023-04-03');
CREATE TABLE paper_forms (number varchar(12) PRIMARY KEY, title varchar(120) NOT NULL, tray varchar(10) NOT NULL);
INSERT INTO paper_forms VALUES
 ('F-02','Leave slip','A1'),('F-03','Expense sheet','A2'),('F-05','Badge replacement','A3'),('F-08','Locker request','B1'),
 ('F-09','Tool loan slip','B2'),('F-13','Accident note','B3'),('F-14','Visitor list','C1'),('F-17','Shift swap','C2');
CREATE TABLE payslips (id int PRIMARY KEY, month varchar(20) NOT NULL, gross decimal(8,2) NOT NULL, deductions decimal(8,2) NOT NULL, net decimal(8,2) NOT NULL);
INSERT INTO payslips VALUES
 (311,'November 2024',2840.00,711.20,2128.80),(312,'December 2024',3420.00,902.35,2517.65),(313,'January 2025',2915.00,734.10,2180.90),
 (314,'February 2025',2915.00,734.10,2180.90),(315,'March 2025',3002.50,761.45,2241.05),(316,'April 2025',2915.00,734.10,2180.90);
CREATE TABLE leave_slips (id int PRIMARY KEY, first_day date NOT NULL, last_day date NOT NULL, days int NOT NULL, signed_by varchar(60) NOT NULL);
INSERT INTO leave_slips VALUES
 (41,'2024-08-05','2024-08-14',8,'Dorian Pell'),(42,'2024-10-21','2024-10-22',2,'Dorian Pell'),
 (43,'2024-12-20','2024-12-20',1,'Marit Oswin'),(44,'2025-02-17','2025-02-21',5,'Dorian Pell'),(45,'2025-04-18','2025-04-18',1,'Dorian Pell');
CREATE USER 'portal'@'%' IDENTIFIED BY 'portal-local';
GRANT SELECT ON portal.* TO 'portal'@'%';
