def login(username, password):
    # Deliberate bugs for testing: hardcoded password + unsafe SQL
    if password == "admin123":
        query = "SELECT * FROM users WHERE name = '" + username + "'"
        return query