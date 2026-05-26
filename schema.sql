DROP TABLE IF EXISTS likes;
DROP TABLE IF EXISTS follow;
DROP TABLE IF EXISTS recipe;
DROP TABLE IF EXISTS user;

CREATE TABLE user(
    user_id INTEGER PRIMARY KEY,
    first_name TEXT,
    last_name TEXT,
    username TEXT UNIQUE,
    email TEXT,
    hash TEXT,
    salt TEXT
);

CREATE TABLE recipe(
    recipe_id INTEGER PRIMARY KEY,
    user_id INTEGER,
    name TEXT,
    description TEXT,
    ingredients TEXT,
    FOREIGN KEY(user_id) REFERENCES user(user_id) ON DELETE CASCADE
);

CREATE TABLE follow(
    follower_id INTEGER,
    followed_id INTEGER,
    FOREIGN KEY(follower_id) REFERENCES user(user_id) ON DELETE CASCADE,
    FOREIGN KEY(followed_id) REFERENCES user(user_id) ON DELETE CASCADE
);

CREATE TABLE likes(
    user_id INTEGER,
    recipe_id INTEGER,
    FOREIGN KEY(user_id) REFERENCES user(user_id) ON DELETE CASCADE,
    FOREIGN KEY(recipe_id) REFERENCES recipe(recipe_id) ON DELETE CASCADE
);
