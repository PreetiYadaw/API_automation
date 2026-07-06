import base64
import requests
import secrets
import os
import json
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA
from Crypto.Hash import SHA256
from Crypto.Signature import pkcs1_15
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Util.Padding import pad

private_key_path = './files/private_key.cer'
eis_public_key_path = './files/ENC_EIS_UAT.cer'

with open(private_key_path, 'r') as f:
    private_key_data = f.read()

private_key = RSA.import_key(private_key_data)

with open(eis_public_key_path, 'r') as f:
    eis_public_key_data = f.read()

eis_public_key = RSA.import_key(eis_public_key_data)

def encrypt_aes_gcm_base64(plaintext, key):
    nonce = key[:12]
    cipher = AES.new(key, AES.MODE_GCM, nonce = nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode('utf-8'))
    encrypted_data = base64.b64encode(ciphertext + tag).decode('utf-8')
    return encrypted_data

def decrypt_aes_gcm_base64(encrypted_data_b64, key):
    decoded_data = base64.b64decode(encrypted_data_b64)
    tag_len = 16
    nonce = key[:12]
    ciphertext = decoded_data[:-tag_len]
    tag = decoded_data[-tag_len:]

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    decrypted_plaintext = cipher.decrypt_and_verify(ciphertext, tag).decode('utf-8')
    return decrypted_plaintext

def get_ds(payload, private_key):
    h = SHA256.new(payload.encode('utf-8'))
    signer = pkcs1_15.new(private_key)
    signature = signer.sign(h)
    digi_sign = base64.b64encode(signature).decode('utf-8')
    return digi_sign

def get_at(eis_public_key, SecretKey):
    cipher_rsa = PKCS1_OAEP.new(eis_public_key)
    encrypted_data = cipher_rsa.encrypt(SecretKey)
    access_token = base64.b64encode(encrypted_data).decode('utf-8')
    return access_token

def get_data_from_eis(payload, RRN, url):
    SecretKey = b'11111111111111111111111111111111'
    encrypted_payload = encrypt_aes_gcm_base64(payload, SecretKey)
    d_s = get_ds(payload, private_key)
    a_t = get_at(eis_public_key, SecretKey)

    headers = {
    'Content-Type': 'application/json',
    'AccessToken': a_t,  # Example for Bearer token authentication
    }

    payload_data = {
        "DIGI_SIGN": d_s,
        "REQUEST": encrypted_payload,
        "REQUEST_REFERENCE_NUMBER": RRN
    }
    try:
        response = requests.post(url, headers=headers, json=payload_data, verify=False, timeout=60)
        response.raise_for_status()
    except requests.exceptions.Timeout:
        print("The request timed out!")
    except requests.exceptions.RequestException as e:
        print(f"POST Request Failed: {e}")

    req_response = response.json()

    decrypted_res_data = decrypt_aes_gcm_base64(req_response['RESPONSE'], SecretKey)

    decoded_sign = base64.b64decode(req_response['DIGI_SIGN'])

    h = SHA256.new(decrypted_res_data.encode('utf-8'))

    verifier = pkcs1_15.new(eis_public_key)
    try:
        verifier.verify(h, decoded_sign)
        print("The signature is valid.\n")
    except (ValueError, TypeError):
        print("The signature is invalid.\n")

    return decrypted_res_data

def get_ckyc_eis(payload, RRN):
    #return json.dumps({"REMARKS":"O.K.","JOURNAL_NUMBER":"000095893","ERROR_CODE":"","ERROR_DESCRIPTION":"","RESPONSE_STATUS":"0"})
    url = "https://eissiuat.sbi.co.in/gen6/gateway/customers/ckyc/Creation"
    return get_data_from_eis(payload, RRN, url)


def get_satb_eis(payload, RRN):
    #return json.dumps({"REMARKS":"O.K.","JOURNAL_NUMBER":"000090802","ERROR_CODE":"","ERROR_DESCRIPTION":"","RESPONSE_STATUS":"0"})
    url = "https://eissiuat.sbi.co.in/gen6/gateway/customers/socialAttribute/amendCreate"
    return get_data_from_eis(payload, RRN, url)

def get_ccod_eis(payload, RRN):
    #return {{"ACCOUNT_NUMBER":"3001214623-9","ERROR_CODE":"","ERROR_DESCRIPTION":"","RESPONSE_STATUS":"0"}}
    url = "https://eissiuat.sbi.co.in/gen6/gateway/customers/accountCreate/ccod"
    return get_data_from_eis(payload, RRN, url)

def get_deposit_eis(payload, RRN):
    url = "https://eissiuat.sbi.co.in/gen6/gateway/customers/depositAccounts/opening"
    return get_data_from_eis(payload, RRN, url)

def get_loan_eis(payload, RRN):
    url = "https://eissiuat.sbi.co.in/gen6/gateway/customers/loanAccount/creation"
    return get_data_from_eis(payload, RRN, url)

def get_pers_cif(payload, RRN):
    #return json.dumps({"CUSTOMER_NUMBER":"85038761947","CIF_CREATION":"000095887","ANNUAL_INCOME":"3652:INVALID EXPIRY DATE","ERROR_CODE":"","ERROR_DESCRIPTION":"","RESPONSE_STATUS":"0"})
    url = "https://eissiuat.sbi.co.in/gen6/gateway/customers/AOF2/personal/cifCreation"
    return get_data_from_eis(payload, RRN, url)

def get_npers_cif(payload, RRN):
    url = "https://eissiuat.sbi.co.in/gen6/gateway/customers/nonPersonal/cifCreation"
    return get_data_from_eis(payload, RRN, url)

def get_kcc_eis(payload, RRN):
    url = "https://eissiuat.sbi.co.in/gen6/gateway/customers/form60/accountCreate/kcc"
    return get_data_from_eis(payload, RRN, url)

def get_pan_eis(payload, RRN):
    url = "https://eissiuat.sbi.co.in/gen6/gateway/customers/pan/accountCreate/ccod"
    return get_data_from_eis(payload, RRN, url)

def get_amend_eis(payload, RRN):
    url = "https://eissiuat.sbi.co.in/gen6/gateway/customers/AOF2/personalCustomerDetails/amend"
    return get_data_from_eis(payload, RRN, url)

def get_cust_bgl_eis(payload, RRN):
    url = "https://eissiuat.sbi.co.in/gen6/gateway/payments/CustomerToBGL/fundTransfer"
    return get_data_from_eis(payload, RRN, url)

def get_cust_cust_eis(payload, RRN):
    url = "https://eissiuat.sbi.co.in/gen6/gateway/payments/customerToCustomer/fundTransfer"
    return get_data_from_eis(payload, RRN, url)

def get_bgl_cust_eis(payload, RRN):
    url = "https://eissiuat.sbi.co.in/gen6/gateway/payments/BGLToCustomer/fundTransfer"
    return get_data_from_eis(payload, RRN, url)

def get_bgl_bgl_eis(payload, RRN):
    url = "https://eissiuat.sbi.co.in/gen6/gateway/payments/BGLToBGL/fundTransfer"
    return get_data_from_eis(payload, RRN, url)

def get_cust_enq_eis(payload, RRN):
    url = "https://eissipreprod.sbi.co.in/gen6/gateway/misc/microservice/CustEnquiry"
    return get_data_from_eis(payload, RRN, url)

def get_CC_enq_eis(payload, RRN):
    url = "https://eissiuat.sbi.co.in/gen6/gateway/payments/CCOD/accountClosure"
    return get_data_from_eis(payload, RRN, url)
