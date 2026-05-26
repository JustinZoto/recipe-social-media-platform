import sqlite3
import os
import hashlib
from flask import Flask, request
import hmac,base64, json

app = Flask(__name__)
db_name = "project2.db"
sql_file = "schema.sql"
db_flag = False

def create_db():
    conn = sqlite3.connect(db_name)
    conn.execute("PRAGMA foreign_keys = ON;")

    
    with open(sql_file, 'r') as sql_startup:
    	init_db = sql_startup.read()
    cursor = conn.cursor()
    cursor.executescript(init_db)
    conn.commit()
    conn.close()
    global db_flag
    db_flag = True
    return conn

def get_db():
    if not db_flag:
        create_db()
    conn = sqlite3.connect(db_name)
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn

def generate_token(username, include_access=True):
    try:
        with open("key.txt", "r") as key_file:
            key = key_file.read().strip()
        header = {"alg": "HS256", "typ": "JWT"}
        payload = {"username": username}
        if include_access:
            payload["access"] = "True"
        header_base64 = base64.urlsafe_b64encode(json.dumps(header).encode()).decode()
        payload_base64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode()
        msg = f"{header_base64}.{payload_base64}".encode()
        sig = hmac.new(key.encode(), msg, hashlib.sha256).hexdigest()
        return f"{header_base64}.{payload_base64}.{sig}"
    except Exception:
        return "NULL"


def validate_token(token):
    try:
        header_base64, payload_base64, sig_hex = token.split('.')
        msg = f"{header_base64}.{payload_base64}".encode()
        with open("key.txt", "r") as key_file:
            key = key_file.read().strip()
        expected_sig = hmac.new(key.encode(), msg, hashlib.sha256).hexdigest()
        if sig_hex != expected_sig:
            return {"status": 2, "username": "NULL"}
        payload_json = base64.urlsafe_b64decode(payload_base64 + "==").decode()
        payload = json.loads(payload_json)
        username = payload.get("username", "NULL")
        if username == "NULL":
            return {"status": 2, "username": "NULL"}
        return {"status": 1, "username": username}
    except Exception:
        return {"status": 2, "username": "NULL"}


@app.route('/', methods=(['GET']))
def index():
	conn = get_db()
	cursor = conn.cursor()
	cursor.execute("SELECT * FROM test;")
	result = cursor.fetchall()
	conn.close()

	return result

@app.route('/test_get/<recipe_id>', methods=(['GET']))
def test_get(recipe_id):
	result = {}
	result['numbers'] = request.args.get('numbers')
	result['recipe_id'] = recipe_id
	result['jwt'] = request.headers['Authorization']

	array_ex = request.args.get('array_ex')
	array_ex = json.loads(array_ex)
	print(array_ex[1])

	return json.dumps(result)


@app.route('/test_post', methods=(['POST']))
def test_post():
	result = request.form

	return result
@app.route('/clear', methods=['GET','POST'])
def clear():
    try:
        conn = get_db()
        conn.close()
    except:
        pass
    if os.path.exists(db_name):
        os.remove(db_name)
    return "Database cleared"
@app.route('/create_user', methods=['POST'])
def create_user():
    conn = get_db()
    cursor = conn.cursor()
    first_name = request.form.get('first_name', '')
    last_name = request.form.get('last_name','')
    username = request.form.get('username','')
    email = request.form.get('email_address','')
    password = request.form.get('password','')
    salt = request.form.get('salt','')
    if(
        not any(c.isupper() for c in password)
        or not any(c.islower() for c in password)
        or not any(c.isdigit() for c in password)
        or len(password)<8):
        conn.close()
        return {"status": 4, "pass_hash": "NULL"}
    hash_obj = hashlib.sha256((password+salt).encode())
    pass_hash = hash_obj.hexdigest()
    cursor.execute(
        "INSERT INTO user(first_name, last_name, username, email, hash, salt) VALUES (?, ?, ?, ?, ?, ?)",
        (first_name, last_name, username, email, pass_hash, salt)
    )

    conn.commit()
    conn.close()
    return {"status": 1, "pass_hash": pass_hash}
@app.route('/login', methods=['POST'])
def login():
    username = request.form.get('username', '')
    password = request.form.get('password', '')
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT hash, salt FROM user WHERE username = ?", (username,))
    row = cursor.fetchone()
    if row is None:
        conn.close()
        return {"status": 2, "jwt": "NULL"}
    stored_hash, salt = row
    hash_obj = hashlib.sha256((password + salt).encode())
    check_hash = hash_obj.hexdigest()
    if check_hash != stored_hash:
        conn.close()
        return {"status": 2, "jwt": "NULL"}
    conn.close()
    jwt_token = generate_token(username, include_access=False)
    return {"status": 1, "jwt": jwt_token}
@app.route('/create_recipe', methods=['POST'])
def create_recipe():
    token = request.headers.get('Authorization', '')
    validation = validate_token(token)
    if validation["status"] != 1:
        return {"status": 2}
    username = validation["username"]
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT user_id FROM user WHERE username = ?", (username,))
    row = cursor.fetchone()
    if row is None:
        conn.close()
        return {"status": 2}
    user_id = row[0]
    name = request.form.get('name', '')
    description = request.form.get('description', '')
    recipe_id = request.form.get('recipe_id', '')
    ingredients = request.form.get('ingredients', '')
    cursor.execute(
        "INSERT INTO recipe (recipe_id, user_id, name, description, ingredients) VALUES (?, ?, ?, ?, ?)",
        (recipe_id, user_id, name, description, ingredients)
    )
    conn.commit()
    conn.close()
    return {"status": 1}

@app.route('/like', methods=['POST'])
def like():
    token = request.headers.get('Authorization', '')
    validation = validate_token(token)
    if validation["status"] != 1:
        return {"status": 2}
    username = validation["username"]
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT user_id FROM user WHERE username = ?", (username,))
    row = cursor.fetchone()
    if row is None:
        conn.close()
        return {"status": 2}
    user_id = row[0]
    recipe_id = request.form.get('recipe_id', '')
    cursor.execute("SELECT recipe_id FROM recipe WHERE recipe_id = ?", (recipe_id,))
    recipe = cursor.fetchone()
    if recipe is None:
        conn.close()
        return {"status": 2}
    cursor.execute("INSERT INTO likes (user_id, recipe_id) VALUES (?, ?)", (user_id, recipe_id))
    conn.commit()
    conn.close()
    return {"status": 1}
@app.route('/view_recipe/<int:recipe_id>', methods=['GET'])
def view_recipe(recipe_id):
    token = request.headers.get('Authorization', '')
    validation = validate_token(token)
    if validation['status'] != 1:
        return {"status": 2}
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT name, ingredients FROM recipe WHERE recipe_id = ?", (recipe_id,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return {"status": 2}
    name, ingredients = row
    ingredients = json.loads(ingredients)
    cursor.execute("SELECT COUNT(*) FROM likes WHERE recipe_id = ?", (recipe_id,))
    likes = cursor.fetchone()[0]
    data = {}
    if request.args.get('name') == 'True':
        data['name'] = name
    if request.args.get('ingredients') == 'True':
        data['ingredients'] = ingredients
    if request.args.get('likes') == 'True':
        data['likes'] = str(likes)
    conn.close()
    return {"status": 1, "data": data}
@app.route('/delete', methods=['POST'])
def delete():
    token = request.headers.get('Authorization', '')
    validation = validate_token(token)
    if validation['status'] != 1:
        return {"status": 2}
    username = request.form.get('username', '')
    if validation['username'] != username:
        return {"status": 2}
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM user WHERE username = ?", (username,))
    conn.commit()
    conn.close()
    return {"status": 1}
@app.route('/follow', methods=['POST'])
def follow():
    token = request.headers.get('Authorization', '')
    validation = validate_token(token)
    if validation['status'] != 1:
        return {'status': 2}
    follower = validation['username']
    username = request.form.get('username', '')
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT user_id FROM user WHERE username=?', (follower,))
    follower_row = cursor.fetchone()
    cursor.execute('SELECT user_id FROM user WHERE username=?', (username,))
    followed_row = cursor.fetchone()
    if not follower_row or not followed_row:
        conn.close()
        return {'status': 2}
    follower_id = follower_row[0]
    followed_id = followed_row[0]
    cursor.execute('INSERT INTO follow (follower_id, followed_id) VALUES (?, ?)', (follower_id, followed_id))
    conn.commit()
    conn.close()
    return {'status': 1}
@app.route('/search', methods=['GET'])
def search():
    token = request.headers.get('Authorization', '')
    validation = validate_token(token)
    if validation["status"] != 1:
        return {'status': 2, 'data': 'NULL'}
    
    username = validation["username"]
    conn = get_db()
    cursor = conn.cursor()
    
    try:
        cursor.execute("SELECT user_id FROM user WHERE username = ?", (username,))
        row = cursor.fetchone()
        if row is None:
            conn.close()
            return {'status': 2, 'data': 'NULL'}
        
        user_id = row[0]
        data = {}
        
        if request.args.get('feed') == 'True':
            cursor.execute('SELECT followed_id FROM follow WHERE follower_id = ?', (user_id,))
            followed_rows = cursor.fetchall()
            followed_ids = [row[0] for row in followed_rows]
            
            if not followed_ids:
                conn.close()
                return {'status': 1, 'data': {}}
            
            placeholders = ','.join(['?'] * len(followed_ids))
            
            query_high = f'''
                SELECT recipe_id, name, description, ingredients
                FROM recipe
                WHERE user_id IN ({placeholders})
                ORDER BY recipe_id DESC
                LIMIT 1
            '''
            cursor.execute(query_high, tuple(followed_ids))
            highest_recipe = cursor.fetchall()
            
            query_low = f'''
                SELECT recipe_id, name, description, ingredients
                FROM recipe
                WHERE user_id IN ({placeholders})
                ORDER BY recipe_id ASC
                LIMIT 1
            '''
            cursor.execute(query_low, tuple(followed_ids))
            lowest_recipe = cursor.fetchall()
            
            recipes = highest_recipe + lowest_recipe
            
            for recipe in recipes:
                recipe_id, name, description, ingredients = recipe
                
                cursor.execute('SELECT COUNT(*) FROM likes WHERE recipe_id = ?', (recipe_id,))
                likes_row = cursor.fetchone()
                likes = likes_row[0] if likes_row else 0
                
                ingredients_list = json.loads(ingredients) if ingredients else []
                
                data[str(recipe_id)] = {
                    'name': name,
                    'description': description,
                    'ingredients': ingredients_list,
                    'likes': str(likes)
                }
        
        elif request.args.get('popular') == 'True':
            cursor.execute('''
                SELECT r.recipe_id, r.name, r.description, r.ingredients, COUNT(l.recipe_id) AS like_count
                FROM recipe r
                LEFT JOIN likes l ON r.recipe_id = l.recipe_id
                GROUP BY r.recipe_id, r.name, r.description, r.ingredients
                ORDER BY like_count DESC, r.recipe_id DESC
                LIMIT 2
            ''')
            
            recipes = cursor.fetchall()
            
            for recipe in recipes:
                recipe_id, name, description, ingredients, like_count = recipe
                ingredients_list = json.loads(ingredients) if ingredients else []
                
                data[str(recipe_id)] = {
                    'name': name,
                    'description': description,
                    'ingredients': ingredients_list,
                    'likes': str(like_count)
                }
        
        elif request.args.get('ingredients'):
            try:
                ingredients_list = json.loads(request.args.get('ingredients'))
                
                cursor.execute('SELECT recipe_id, name, description, ingredients FROM recipe')
                all_recipes = cursor.fetchall()
                
                matching_recipes = []
                for recipe in all_recipes:
                    recipe_id, name, description, ing_str = recipe
                    
                    if not ing_str:
                        continue
                        
                    recipe_ings = json.loads(ing_str)
                    
                    if all(i in ingredients_list for i in recipe_ings):
                        matching_recipes.append(recipe)
                
                for recipe in matching_recipes:
                    recipe_id, name, description, ing_str = recipe
                    
                    cursor.execute('SELECT COUNT(*) FROM likes WHERE recipe_id = ?', (recipe_id,))
                    likes = cursor.fetchone()[0]
                    
                    ingredients = json.loads(ing_str)
                    
                    data[str(recipe_id)] = {
                        'name': name,
                        'description': description,
                        'ingredients': ingredients,
                        'likes': str(likes)
                    }
                    
            except json.JSONDecodeError:
                conn.close()
                return {'status': 2, 'data': 'NULL'}
        
        else:
            conn.close()
            return {'status': 2, 'data': 'NULL'}
        
        conn.close()
        return {'status': 1, 'data': data}
        
    except Exception as e:
        conn.close()
        return {'status': 2, 'data': 'NULL'}
@app.before_request
def initialize_database():
    if not os.path.exists(db_name):
        create_db()

