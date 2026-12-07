"""Original English training corpus + word lists used by the AI modules.

The sentences train the n-gram language model (for the auto-cracker) and are
encrypted with random keys to generate the Cipher Detective training set.
"""

SENTENCES = """
The meeting with the security team starts at nine in the morning tomorrow.
Please send the final report to the professor before the end of the week.
Our network was attacked last night but the firewall blocked most of the traffic.
Never share your password with anyone even if they claim to work for the bank.
The students worked together to build a secure messaging application.
We will transfer the money to the new account after the manager approves it.
Attack at dawn and hold the bridge until the reinforcements arrive.
The secret meeting point has been moved to the old library near the river.
Cryptography protects information by transforming it into an unreadable form.
A strong key is the most important part of any encryption system.
The weather today is sunny with a light breeze coming from the north.
She opened the door slowly and looked inside the dark empty room.
Every message must be signed so that the receiver can verify the sender.
The hospital keeps patient records in an encrypted database for privacy.
He forgot his umbrella at home and walked through the rain to the station.
The company announced that customer data was exposed in a recent breach.
Modern block ciphers such as AES are designed to resist statistical attacks.
The enemy intercepted our message but they could not read its contents.
Remember to update your operating system and install the latest patches.
Two factor authentication adds an extra layer of protection to your account.
The library will be closed on Friday because of the national holiday.
They decided to travel to the mountains for a quiet weekend away from the city.
The algorithm takes a plaintext and a key and produces a ciphertext.
Hackers often use phishing emails to trick people into revealing information.
Our team meets every Sunday to discuss the progress of the project.
The treasure is buried under the tallest tree on the eastern side of the island.
Please confirm the delivery address and the time of the shipment.
The lecture explained how public key cryptography solves the key exchange problem.
A hash function maps data of any size to a fixed size digest.
The general ordered his soldiers to wait for the signal before moving forward.
Computers can try millions of keys per second against a weak cipher.
I will call you when the train arrives at the central station tonight.
The new policy requires all employees to change their passwords every year.
Data integrity means that information has not been changed by an attacker.
My grandmother tells the most interesting stories about her childhood.
The final exam will cover symmetric ciphers hashing and digital signatures.
Keep the backup drive in a safe place away from the main office.
The spy carried the documents hidden inside the cover of an old book.
Frequency analysis was used for centuries to break substitution ciphers.
Our shop offers free delivery for all orders above one hundred pounds.
The engineers tested the system under heavy load for three days.
Without authentication an attacker can modify the message without being detected.
The children played football in the park until the sun went down.
Encryption alone does not guarantee that a message comes from the right person.
The server logs show many failed login attempts from an unknown address.
We need to finish the presentation and practice the live demonstration.
The river flows through the valley and reaches the sea after many miles.
Salting passwords prevents attackers from using precomputed rainbow tables.
The captain wrote in his journal that the storm lasted for four days.
Please do not reply to this email because the mailbox is not monitored.
The museum displays ancient machines that were used to encrypt military orders.
A good teacher explains difficult ideas with simple and clear examples.
The bank detected unusual activity and temporarily locked the credit card.
We should meet at the coffee shop next to the university gate at noon.
Information security depends on confidentiality integrity and availability.
The old castle stands on a hill overlooking the small fishing village.
Key derivation functions make each password guess slow and expensive.
The project deadline was extended by one week because of the exams.
He studied mathematics and computer science at the same university.
The message was hidden in plain sight inside an ordinary letter.
Our results show that the modern algorithm is both fast and secure.
Many people still use simple passwords like their names or birthdays.
The pilot announced that the plane would land in twenty minutes.
Digital signatures provide authentication integrity and non repudiation.
The farmer wakes up early every day to take care of the animals.
Store the private key securely and never upload it to a public website.
The detective examined the room carefully looking for any small clue.
An attacker who knows the algorithm should still not be able to read the message.
The orchestra played a beautiful concert in the city hall last night.
Random numbers are essential for generating keys and initialization vectors.
The report recommends replacing the outdated cipher with a modern standard.
This is a confidential message that only the intended reader should see.
The quick brown fox jumps over the lazy dog near the river bank.
""".strip().splitlines()

COMMON_WORDS = """
the of and to a in is it you that he was for on are with as i his they be at one have this from or had by
not word but what some we can out other were all there when up use your how said an each she which do their
time if will way about many then them write would like so these her long make thing see him two has look more
day could go come did number sound no most people my over know water than call first who may down side been
now find any new work part take get place made live where after back little only round man year came show
every good me give our under name very through just form sentence great think say help low line differ turn
cause much mean before move right boy old too same tell does set three want air well also play small end put
home read hand port large spell add even land here must big high such follow act why ask men change went light
kind off need house picture try us again animal point mother world near build self earth father head stand own
page should country found answer school grow study still learn plant cover food sun four between state keep eye
never last let thought city tree cross farm hard start might story saw far sea draw left late run while press
close night real life few north open seem together next white children begin got walk example ease paper group
always music those both mark often letter until mile river car feet care second book carry took science eat
room friend began idea fish mountain stop once base hear horse cut sure watch color face wood main enough plain
girl usual young ready above ever red list though feel talk bird soon body dog family direct pose leave song
measure door product black short numeral class wind question happen complete ship area half rock order fire south
problem piece told knew pass since top whole king space heard best hour better true during hundred five remember
step early hold west ground interest reach fast verb sing listen six table travel less morning ten simple several
toward war lay against pattern slow center love person money serve appear road map rain rule govern pull cold
notice voice unit power town fine certain fly fall lead cry dark machine note wait plan figure star box noun field
rest correct able pound done beauty drive stood contain front teach week final gave green oh quick develop ocean
warm free minute strong special mind behind clear tail produce fact street inch multiply nothing course stay wheel
full force blue object decide surface deep moon island foot system busy test record boat common gold possible
plane stead dry wonder laugh thousand ago ran check game shape equate hot miss brought heat snow tire bring yes
distant fill east paint language among secret message attack dawn key password security encrypt decrypt cipher
team bank account money transfer meeting report send data network hacker system computer email server user
login private public signature hash algorithm student university professor project exam enemy soldier general
bridge castle treasure library station train delivery address policy employee safe office spy document
""".split()

WORDSET = set(COMMON_WORDS)

# Candidate keys for dictionary attacks against keyword ciphers
KEYWORDS = sorted(set("""
key secret cipher crypto security password monarchy playfair keyword london paris cairo egypt alexandria
python computer science network attack defense shield sword dragon falcon eagle tiger lion wolf phoenix
victory freedom liberty kingdom castle knight queen king prince princess diamond silver golden emerald
hidden shadow mystery puzzle enigma vigenere caesar lemon orange apple banana cherry mango summer winter
spring autumn ocean river mountain desert island harbor bridge tower garden forest thunder lightning storm
alpha bravo charlie delta echo foxtrot zulu matrix vector binary quantum cyber hacker firewall router
student teacher doctor engineer professor university college school library planet galaxy rocket
moon star sun earth fire water wind stone music guitar piano football arena redteam blueteam
""".split()))

# Well-known weak passwords — the strength analyser warns if a password matches one
COMMON_PASSWORDS = """
123456 password 123456789 12345678 12345 qwerty 1234567 111111 1234567890 123123 abc123 1234 password1
iloveyou 1q2w3e4r 000000 qwerty123 zaq12wsx dragon sunshine princess letmein 654321 monkey 27653 1qaz2wsx
123321 qwertyuiop superman asdfghjkl football baseball welcome admin login master hello freedom whatever
qazwsx trustno1 starwars passw0rd shadow michael jennifer jordan hunter killer soccer batman charlie
andrew thomas ashley daniel robert jessica pepper michelle buster hockey ranger harley george summer
computer internet secret cookie flower purple orange matrix mustang access cheese chelsea arsenal liverpool
barcelona realmadrid ahmed mohamed mahmoud egypt cairo alexandria ahly zamalek salah messi ronaldo
love lovely angel angels family friends forever samsung iphone android google apple banana chocolate
pokemon minecraft naruto spiderman ironman avengers blink182 diamond silver golden secret123 admin123
root toor test test123 guest default changeme qwe123 asd123 zxc123 pass pass123 mypassword student
university college teacher doctor engineer hacker security cyber crypto bitcoin money dollar
""".split()
