"""Texts and lists of the Pellworth site."""

ARTICLES = [
    ("Floors", "Mopping a stone floor", "Use 2 buckets, 1 for clean water and 1 for the rest. Change both after 40 square metres."),
    ("Floors", "Removing chewing gum", "Freeze it with a spray, wait a minute and lift it with a plastic scraper."),
    ("Windows", "Window cleaning in winter", "Add a little spirit to the water and work from the top down, 1 pane at a time."),
    ("Windows", "Frames and seals", "Wipe the seals twice a year and rub them with glycerine, so that they do not freeze."),
    ("Kitchens", "Degreasing an extractor hood", "Soak the filters for 20 minutes and dry them flat."),
    ("Kitchens", "The coffee machine", "Descale it every 3 months. Two rinses are enough."),
    ("Offices", "Desks and keyboards", "Dry cloth first, damp cloth second. Never spray on the keys."),
    ("Offices", "Emptying bins", "Sort paper and packaging on the trolley, not in the yard."),
    ("Stairs", "Handrails", "Wipe them daily and look for splinters while you are there."),
]

SERVICES = {
    "Office round": "Bins, desks, floors and kitchens, on weekday evenings.",
    "Window service": "Inside and outside, up to the fourth floor.",
    "Stairwell care": "Steps, handrails and letter boxes, once or twice a week.",
    "Deep clean": "Two days, five people, everything moves.",
    "Move-out clean": "Empty rooms, ready for the next tenant.",
}

PRICES = {
    "Office round": ("49.00 per visit", "2 hours"), "Window service": ("3.40 per pane", "by the pane"),
    "Stairwell care": ("28.00 per visit", "45 minutes"), "Deep clean": ("980.00", "2 days"), "Move-out clean": ("6.20 per square metre", "1 day"),
}

TEAM = [("Maeve O'Dowd", "Windows", "Lead"), ("Tomas Birk", "Offices", "Evening round"), ("Ines Falk", "Offices", "Evening round"),
        ("Rufus D'Arnay", "Stairs", "Morning round"), ("Greta Moll", "Kitchens", "Lead"), ("Samir Holt", "Windows", "Climber"),
        ("Bente Krog", "Stairs", "Morning round"), ("Jory Pike", "Offices", "Keys")]

SUPPLIES = [("CL-01", "Neutral floor cleaner", 6.80), ("CL-02", "Glass concentrate", 5.10), ("CL-04", "Descaler", 7.45), ("CL-07", "Kitchen degreaser", 8.20),
            ("TO-11", "Flat mop, 40 cm", 14.90), ("TO-12", "Squeegee, 35 cm", 11.30), ("TO-15", "Bucket, twin", 32.00), ("TO-19", "Microfibre cloth, ten", 9.60),
            ("PA-21", "Paper towel, box", 18.40), ("PA-24", "Bin liners, 60 l", 4.75)]

BUILDINGS = {"mill": "The Mill", "quay": "Quay Offices", "arcade": "Station Arcade"}

AUDITS = {118: ("The Mill", "4 March 2025", "Good, two handrails missed"), 119: ("Quay Offices", "11 March 2025", "Very good"),
          120: ("Station Arcade", "18 March 2025", "Good, glass doors streaky"), 121: ("The Mill", "1 April 2025", "Very good")}

GLOSSARY = {"d": [("Dwell time", "How long a cleaner must stay wet on the surface.")], "m": [("Microfibre", "A cloth that holds dirt without chemicals.")],
            "n": [("Neutral cleaner", "A cleaner with a pH of about 7.")], "s": [("Squeegee", "A rubber blade for glass."), ("Streak", "What a dirty squeegee leaves.")]}

LOST = [("Umbrella, blue", "The Mill"), ("Reading glasses", "Quay Offices"), ("Child's glove", "Station Arcade"), ("Thermos flask", "The Mill"), ("Umbrella, black", "Quay Offices")]

KEYS = {"Jory Pike": 14, "Maeve O'Dowd": 6, "Greta Moll": 5, "Rufus D'Arnay": 3}

ROTA = [("Tomas Birk", "Monday", "The Mill"), ("Ines Falk", "Monday", "Quay Offices"), ("Rufus D'Arnay", "Tuesday", "Station Arcade"),
        ("Maeve O'Dowd", "Wednesday", "The Mill"), ("Tomas Birk", "Thursday", "Quay Offices"), ("Bente Krog", "Friday", "Station Arcade")]

CHECKLIST = [("kitchen", "Wipe the worktop", True), ("kitchen", "Empty the dishwasher", False), ("lobby", "Vacuum the mats", True),
             ("lobby", "Clean the glass doors", False), ("stairs", "Wipe the handrails", True)]

MESSAGES = ["The lift at the Mill is out of order until Thursday.", "New gloves are in the cupboard behind the lobby desk.",
            "Quay Offices: please use the side door, the front door sticks.", "Somebody left a ladder in the arcade. It isn't ours."]

PAGES = {
    "about": ("About us", ["Pellworth has cleaned offices, shops and stairwells since 1987. We are forty-six people and three small vans."]),
    "how-we-work": ("How we work", ["You get the same two people each week. They know where the light switch is and which plant belongs to whom.",
                                    "Once a month a team lead walks through and writes a short note, which you can read here."]),
    "jobs": ("Jobs", ["We look for someone for the morning round, from 5:30 to 9:30, four days a week.", "Ring us or come by. Coffee is on from five."]),
    "environment": ("Water and waste", ["We use concentrates and refill our bottles. A bucket of water does more than a bucket of foam."]),
    "holidays": ("Holiday service", ["Between 23 December and 2 January we only do emergencies. The number is on your contract."]),
    "terms": ("Terms", ["We bill at the end of the month. You can stop a contract with four weeks' notice."]),
}
