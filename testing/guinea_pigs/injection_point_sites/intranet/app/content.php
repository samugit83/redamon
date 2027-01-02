<?php
declare(strict_types=1);

const MENU = ['/news' => 'News', '/documents/find' => 'Documents', '/people/find' => 'People', '/departments' => 'Departments',
    '/tools' => 'Tools', '/my' => 'My page', '/canteen' => 'Canteen'];

const SIDE = [
    'Find' => ['/documents/find' => 'Policies and documents', '/forms/find' => 'Paper forms', '/people/find' => 'Colleagues',
        '/rooms/find' => 'Meeting rooms', '/phonebook/lookup' => 'Extensions', '/badges/lookup' => 'Badges'],
    'Do' => ['/signatures' => 'Mail signature', '/doorplates' => 'Door plate', '/tools/link-check' => 'Link check',
        '/tools/patch-check' => 'Patch panel', '/bookmarks' => 'Bookmarks', '/suggestions' => 'Suggestion box'],
    'Read' => ['/holidays' => 'Holidays', '/travel' => 'Travel', '/benefits' => 'Benefits', '/first-aid' => 'First aid',
        '/onboarding' => 'New here?', '/it-help' => 'IT help', '/vacancies' => 'Vacancies', '/parking' => 'Parking'],
];

const NEWS = [
    'new-paint-line' => ['title' => 'The new paint line is running', 'date' => '14 April 2025',
        'text' => 'After six weeks of installation the second paint line started on Monday. Shift plans change from May; your team lead has the details.'],
    'canteen-hours' => ['title' => 'Canteen opens earlier', 'date' => '2 April 2025',
        'text' => 'From this month breakfast starts at 6:15, so the early shift can eat before the bell.'],
    'cycle-week' => ['title' => 'Cycle to work week', 'date' => '24 March 2025',
        'text' => 'Forty-one colleagues left the car at home. Together they rode 2,318 kilometres. The prize, a set of lights, goes to the tool shop.'],
    'warehouse-move' => ['title' => 'Warehouse B moves', 'date' => '10 March 2025',
        'text' => 'Small parts are now stored in hall 4. Please send pallets to gate 7 and not to gate 3.'],
];

const DEPARTMENTS = [
    'assembly' => ['name' => 'Assembly', 'lead' => 'Marit Oswin', 'text' => 'Builds pumps and valves in three shifts.'],
    'logistics' => ['name' => 'Logistics', 'lead' => 'Dorian Pell', 'text' => 'Receives, stores and ships. Runs gates 5 to 9.'],
    'finance' => ['name' => 'Finance', 'lead' => 'Yara Lindqvist', 'text' => 'Pays invoices on Tuesdays and Thursdays.'],
    'design' => ['name' => 'Design', 'lead' => 'Kester Vane', 'text' => 'Draws new parts and keeps the drawings of the old ones.'],
    'service' => ['name' => 'Service desk', 'lead' => 'Ottilie Brandt', 'text' => 'Extension 4100, room B1-07, from 7 to 17.'],
];

const PAGES = [
    'about' => ['title' => 'About the portal', 'text' => ['The portal is run by the service desk. It holds what used to hang on the board next to the time clock.',
        'Missing something? Put a note in the suggestion box.']],
    'holidays' => ['title' => 'Holidays', 'text' => ['The works close from 4 to 15 August and from 24 December to 2 January.',
        'Ask for other days at least three weeks ahead. Your team lead signs the slip.']],
    'travel' => ['title' => 'Travel', 'text' => ['Book trains through the travel desk. A car is for places without a station.',
        'Keep every receipt and hand them in within thirty days.']],
    'benefits' => ['title' => 'Benefits', 'text' => ['Everyone gets the canteen discount, a work jacket each second year and free entry to the pool in Lower Corvane.',
        'After five years there is an extra week of holiday.']],
    'first-aid' => ['title' => 'First aid', 'text' => ['Boxes hang next to each hall door. Call 4112 for the first aider on duty.',
        'Write every accident in the green book, the small ones too.']],
    'onboarding' => ['title' => 'New here?', 'text' => ['Collect your badge at gate 1, your shoes at the store and your locker key from your team lead.',
        'On the first Friday of the month there is coffee for everybody who started recently.']],
    'it-help' => ['title' => 'IT help', 'text' => ['Printers: try the other tray first. Screens: check the cable at both ends.',
        'If neither helps, ring extension 4100.']],
    'vacancies' => ['title' => 'Vacancies', 'text' => ['Assembly looks for two fitters for the late shift. Design looks for a draughtsperson, part time.',
        'Speak to the lead of the department before you apply.']],
    'parking' => ['title' => 'Parking', 'text' => ['Lot A is for early shifts, lot B for everyone else. Visitors park in front of gate 1.',
        'The two charging posts are free for four hours at a time.']],
];
