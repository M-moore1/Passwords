import string
import random
from datetime import date
import Pass_Manager

lower_alphabet = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z']
upper_alphabet = [x.upper() for x in lower_alphabet]
numbers = [1, 2, 3, 4, 5, 6, 7, 8, 9, 0]
specials = ['.', '!', '?', '#', '/']
everything = lower_alphabet + upper_alphabet + numbers + specials





def prob_random():
    """
    Testing the statistical probability of guessing the password randomly.
    Generating several thousand random passwords with prior knowledge of schema in order to see if there is a match.
    What does the adversary know?
    - 
    """
    pass



def main():
    for i in range(100):
        random.shuffle(everything)
        print(''.join(map(str, everything[:10])))






if __name__ == "__main__":
    main()