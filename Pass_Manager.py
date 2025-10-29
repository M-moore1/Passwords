import string
import random
from datetime import date, datetime
import hashlib
import getpass

lower_alphabet = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z']
upper_alphabet = [x.upper() for x in lower_alphabet]
numbers = [1, 2, 3, 4, 5, 6, 7, 8, 9, 0]
specials = ['.', '!', '?', '#', '/']
everything = lower_alphabet + upper_alphabet + numbers + specials


def make_acceptable():
    """
    Must contain:
        1 lower alpha char
        1 upper alpha char
        1 numeric char
        1 special char
        Size is 5 because of -_ _ _ _
    """
    x = ''
    x += lower_alphabet[random.randint(0, 25)]
    x += upper_alphabet[random.randint(0, 25)]
    x += str(numbers[random.randint(0, 9)])
    x += specials[random.randint(0, 4)]
    return "-" + x


def create_cipherbet():
    """
    Will randomly compile a new 'cipherbet' to encode a plain phrase
    Reshuffles and removes 15 items each iteration, final product is 15 (produced a wider spread of characters)
    """

    random.shuffle(everything)
    new_cipherbet = everything[:45]

    random.shuffle(new_cipherbet)
    new_cipherbet = new_cipherbet[:30]

    random.shuffle(new_cipherbet)
    new_cipherbet = new_cipherbet[:10]

    return new_cipherbet


def get_plainphrase():
    plain_phrase = input("Enter a word {size limit 6 char}:\n> ")
    return plain_phrase


def make_password_raw_data():
    cipherbet = create_cipherbet()
    acceptable_component = make_acceptable()
    current_date = date.today()
    current_time = datetime.now().strftime('%H:%M:%S')

    return cipherbet, acceptable_component, current_date, current_time


def create_password():
    """
    Creates a small 12 char password randomly without input.
    """
    comp1 = create_cipherbet()
    comp2 = make_acceptable()
    #return ''.join(comp1[:7]) + comp2
    return ''.join(map(str, comp1[:7])) + comp2


def create_password_from_input(plain_phrase, cipherbet, acceptable_component, current_date, current_time):
    """
    Compiles the final password with a final size of 12
    """
    
    password = ''
    acceptable_component = acceptable_component
    cipherbet = cipherbet

    temp = 0
    for i in str(current_time):
        temp += ord(i)
    
    randomizer_component = temp
    temp = 0
    
    for i in str(current_date):
        temp += ord(i)
    
    randomizer_component = randomizer_component * temp

    
    return randomizer_component


def make_salt():
    for i in range(10):
        random.shuffle(everything)
    salt = ''.join(map(str, everything[:16]))
    return salt

def hash_item(text, salt):
    hashed_password = hashlib.sha256((text + salt).encode('utf-8')).hexdigest()
    return hashed_password

def hash_log_info(hashed_password):
    current_date = date.today()
    current_time = datetime.now().strftime('%H:%M:%S')
    log_info = (
        f"-------------------\n"
        f"{current_date} {current_time}\n"
        f"{hashed_password}\n"
        f"-------------------\n"
    )
    #print(log_info)
    hashed_log_info = hashlib.sha256(log_info.encode('utf-8')).hexdigest()
    return hashed_log_info



def store_password(service, username, password):
    log_info = (
        f"-------------------\n"
        f"Service: {service}\n"
        f"User: {username}"
        f"Pass: {password}\n"
        f"-------------------\n"
    )
    hashed_log_info = hash_item(log_info, "")
    with open("Passwords/Password_LogFile.txt", "a+") as f:
        f.write(hashed_log_info)
        f.write("\n")

def read_password():
    pass


def main():

    print("1. Suggest random password\n2. Create password from input\n\n3. View Stored Passwords\n4. Store a password\n")
    choice = int(input("Enter choice: "))

    match choice:
        case 1:
            print(f"Here is your suggested strong password: {create_password()}\n")
        case 2:
            print("I'm sorry this feature is not available yet")
        case 3:
            pass
        case 4:
            service = hash_item(input("Service >> "), "")
            username = hash_item(input("Username >> "), "")
            
            salt = make_salt()
            password = hash_item(getpass.getpass("Password >> "), salt)
            password2 = hash_item(getpass.getpass("Re-Enter Password >> "), salt)

            if password == password2:
                store_password(service, username, password)
            else:
                print("Passwords do not match, retry")





if __name__ == "__main__":
    main()