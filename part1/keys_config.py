# Hardcoded cryptographic parameters from the List of Keys document
# Each inventory has: p, q, e
# Then we have to derive the value of n, phi_n, d

INVENTORY_KEYS = {
    "A": {
        "p": 1210613765735147311106936311866593978079938707,
        "q": 1247842850282035753615951347964437248190231863,
        "e": 815459040813953176289801,
    },
    "B": {
        "p": 787435686772982288169641922308628444877260947,
        "q": 1325305233886096053310340418467385397239375379,
        "e": 692450682143089563609787,
    },
    "C": {
        "p": 1014247300991039444864201518275018240361205111,
        "q": 904030450302158058469475048755214591704639633,
        "e": 1158749422015035388438057,
    },
    "D": {
        "p": 1287737200891425621338551020762858710281638317,
        "q": 1330909125725073469794953234151525201084537607,
        "e": 33981230465225879849295979,
    },
}


# Inventory initial records (from Assignment 1 scenario)
# Each node starts with 3 existing records and a 4th will be added in this demo.

INITIAL_RECORDS = {
    "A": [
        {"item_id": "001", "quantity": 32, "price": 41, "location": "D"},
        {"item_id": "002", "quantity": 20, "price": 91, "location": "C"},
        {"item_id": "003", "quantity": 22, "price": 14, "location": "B"},
    ],
    "B": [
        {"item_id": "001", "quantity": 32, "price": 41, "location": "D"},
        {"item_id": "002", "quantity": 20, "price": 91, "location": "C"},
        {"item_id": "003", "quantity": 22, "price": 14, "location": "B"},
    ],
    "C": [
        {"item_id": "001", "quantity": 32, "price": 41, "location": "D"},
        {"item_id": "002", "quantity": 20, "price": 91, "location": "C"},
        {"item_id": "003", "quantity": 22, "price": 14, "location": "B"},
    ],
    "D": [
        {"item_id": "001", "quantity": 32, "price": 41, "location": "D"},
        {"item_id": "002", "quantity": 20, "price": 91, "location": "C"},
        {"item_id": "003", "quantity": 22, "price": 14, "location": "B"},
    ],
}

# New record that inventory A will add and proposed to another inventory
NEW_RECORD = {"item_id": "004", "quantity": 12, "price": 9, "location": "A"}
