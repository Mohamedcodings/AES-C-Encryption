#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>


const uint8_t SBox[256] = {
  //0     1    2      3     4    5     6     7      8    9     A      B    C     D     E     F
  0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
  0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
  0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
  0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
  0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
  0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
  0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
  0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
  0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
  0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
  0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
  0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
  0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
  0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
  0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
  0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};






uint32_t aes128_extended_key[4*11] = {
    0x3F1E2D4C, 0x5B6A7C8D, 0x9C0F1B2A, 0x4D3E5F6A,
    0x8A9B0C1D, 0x2E3F4A5B, 0x6A7B8C9D, 0x0E1F2A3B,
    0x4A5B6C7D, 0x8E9F0A1B, 0x2A3B4C5D, 0x6E7F8A9B,
    0xACBDCEDF, 0xEF012345, 0x6789ABCD, 0x01234567,
    0x89ABCDEF, 0x12345678, 0x90ABCDEF, 0x56789ABC,
    0xDE012345, 0x6789ABCD, 0xEF012345, 0x6789ABCD,
    0xABCDEF01, 0x23456789, 0xABCDEF01, 0x23456789,
    0xABCDEF01, 0x23456789, 0xABCDEF01, 0x23456789,
    0xABCDEF01, 0x23456789, 0xABCDEF01, 0x23456789,
    0xABCDEF01, 0x23456789, 0xABCDEF01, 0x23456789,
    0xABCDEF01, 0x23456789, 0xABCDEF01, 0x23456789
};







void AddRoundKey(int round,uint32_t aes_state[4]){

    for (int i=0; i<4; i++){

        aes_state[i] ^= aes128_extended_key[round * 4 + i];

    }
}



// pour substitution
void SubBytes(uint32_t aes_state[4]) {

    for (int i=0; i<4; i++){

        for(int j=0; j<4; j++) {


        uint8_t upper_nibble = (aes_state[i] >> (j * 8 + 4)) & 0xF;
        
        uint8_t lower_nibble = (aes_state[i] >> (j * 8)) & 0xF;
            
        uint8_t duo_byte = SBox[16*upper_nibble+lower_nibble];

            aes_state[i] &= ~(0xFF << (j * 8)); // clears exis byte
            aes_state[i] |= (duo_byte << (j * 8)); // replace
        }
    }
}



uint8_t InvSBox[256] = {};

void inverseur(){
    for(int i=0; i<256; i++){
        InvSBox[SBox[i]] = i;
    }
}


void InvSubBytes(uint32_t aes_state[4]) {
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 4; j++) {
            
            uint8_t upper_nibble = (aes_state[i] >> (j * 8 + 4)) & 0xF;


            uint8_t lower_nibble = (aes_state[i] >> (j * 8)) & 0xF;
            
            uint8_t duo_byte = InvSBox[16*upper_nibble+lower_nibble];

            aes_state[i] &= ~(0xFF << (j * 8)); // clears exis byte
            aes_state[i] |= (duo_byte << (j * 8)); // replace
        }
    }
}



// pour décalage des lignes
void ShiftRows(uint32_t aes_state[4]) {
    uint8_t stateArray[4][4];

  
    // on transforme l'état aes en tableau 4x4
    for(int i=0; i<4; i++){
        
        for (int j=0; j<4; j++){
            stateArray[3-j][i] = aes_state[i] & 0xFF;
            aes_state[i] >>= 8;
        }

    }

    // rotation des lignes

    for (int i=1; i<4; i++){
        uint8_t temp;

        for(int j=0; j<i; j++) {
            temp = stateArray[i][0];
            for (int k=0; k < 3; k++) {
                stateArray[i][k] = stateArray[i][k + 1];
            }

            stateArray[i][3] = temp;
        }
    }

    // Remettre les données dans aes_state


    for (int i=0; i<4; i++) {
        aes_state[i] = 0;
        for(int j=0; j < 4; j++) {
           
            aes_state[i] ^= stateArray[j][i];
            if(j != 3) {
                aes_state[i] <<= 8;
            }
        }

    }

}

void InvShiftRows(uint32_t aes_state[4]){
    for(int i=0; i<3; ++i){
        ShiftRows(aes_state);
    }

}


void MixColumns(uint32_t aes_state[4]) {
    const uint8_t mixMatrix[4][4] = {
        {0x02, 0x03, 0x01, 0x01},
        {0x01, 0x02, 0x03, 0x01},
        {0x01, 0x01, 0x02, 0x03},
        {0x03, 0x01, 0x01, 0x02}
    };


    uint8_t result[4][4];

    // Extract and store
    uint8_t column[4][4];
    for(int i=0; i<4; i++){
       
        for(int j=0; j<4; j++){
            column[3-j][i] = aes_state[i] & 0xFF;
            aes_state[i] >>= 8;
        }
    }



    // Perform multpx
    for (int i=0; i<4; i++){

        for (int j=0; j<4; j++){
        uint8_t product = 0;
            for (int k=0; k<4; k++) {

                uint8_t gMulResult = 0;
                uint8_t a = column[k][j];
                uint8_t b = mixMatrix[i][k];

                while (a != 0 && b != 0){
                    if (b & 1) {
                        gMulResult ^= a;
                    }

                    if (a & 0x80) {
                    
                        a = (a << 1) ^ 0x1B;
                    } 
                    else{
                        a <<= 1;
                    }
                    b >>= 1;
                }

                product ^= gMulResult;
            }

            result[i][j] = product;
        }
    }

    // Restore la data
    for (int i=0; i<4; i++){

        aes_state[i] = 0;
        for (int j=0; j<4; j++){
            aes_state[i] ^= result[j][i];
            if (j != 3){

                aes_state[i] <<= 8;
            }
        }
    }
}



void InvMixColumns(uint32_t aes_state[4]) {
    const uint8_t mixMatrix[4][4] = {

        {0x0E, 0x0B, 0x0D, 0x09},
        {0x09, 0x0E, 0x0B, 0x0D},
        {0x0D, 0x09, 0x0E, 0x0B},
        {0x0B, 0x0D, 0x09, 0x0E}
    };

    uint8_t result[4][4];

    // Extract and store
    uint8_t column[4][4];
    for (int i=0; i<4; i++) {
        for (int j=0; j<4; j++) {
            
            column[3-j][i] = aes_state[i] & 0xFF;
            aes_state[i] >>= 8;
        }
    }

    // multpx
    for (int i=0; i<4; i++) {
        for (int j=0; j<4; j++){

            uint8_t product = 0;
            for (int k=0; k<4; k++){


                uint8_t gMulResult = 0;
                uint8_t a = column[k][j];
                uint8_t b = mixMatrix[i][k];

                while (a != 0 && b != 0) {
                    if (b & 1){

                        gMulResult ^= a;
                    }
                    if(a & 0x80) {
                        a = (a << 1) ^ 0x1B; 
                    } 
                    else {
                        a <<= 1;
                    }

                    b >>= 1;
                }

                product ^= gMulResult;
            }
            result[i][j] = product;
        }
    }




    // restore data
    for (int i=0; i<4; i++) {
        aes_state[i] = 0;
        for(int j=0; j < 4; j++) {
           
            aes_state[i] ^= result[j][i];
            if(j != 3) {
                aes_state[i] <<= 8;
            }

        }
    }
}
 

void aes_encryption(uint32_t aes_state[4], uint32_t aes128_extended_key[4 * 11]) {
    AddRoundKey(0,aes_state);
    for (int i = 1; i < 10; i++){

        SubBytes(aes_state);
        ShiftRows( aes_state);
        MixColumns( aes_state);
        AddRoundKey(i, aes_state);
    }


    SubBytes( aes_state);
    ShiftRows( aes_state);
    AddRoundKey(10, aes_state);
    
}

void aes_decryption(uint32_t aes_state[4],uint32_t aes128_extended_key[4*11]) {
    inverseur();

    AddRoundKey(10,aes_state);
    InvShiftRows(aes_state);

    InvSubBytes(aes_state);
    
    for (int i=9; i>0; i--) {
        AddRoundKey(i,aes_state);
        InvMixColumns(aes_state);

        InvShiftRows(aes_state);
        InvSubBytes(aes_state);
    }
    AddRoundKey(0,aes_state);

}

void aes_cbc(uint32_t* message, int m_len, uint32_t aes128_extended_key[4*11], uint32_t iv[4]) {
    
    int blocks = m_len / 128; // nbr de blocs complets (128 bits par bloc)

    int remaining = m_len % 128; // taille restante si le message n'est pas un multiple de 128 bits


    // parcourir chaque bloc du message
    for (int i=0; i<blocks; i++){
        uint32_t* block = message + 4 * i;


        if (i==0){
            for (int j=0; j<4; j++) {
                block[j] ^= iv[j];
            }

        } 
        
        else {
            for (int j=0; j<4; j++){

                block[j] ^= message[4 * (i - 1) + j];
            }
        }

        // encrypt
        aes_encryption(block, aes128_extended_key);
    }


    // si il reste des bits apres les blocs complets, on les chiffre aussi
    if(remaining > 0){
        int n = (remaining + 31) / 32;  // calculer combien de mots de 32 bits sont nécessaires
        uint32_t block[4] = {0};

        // copier les bits restants dans le bloc temporaire

        for (int i=0; i<n; i++){
            block[i] = *(message + 4 * blocks + i);
        }


        // XOR avec le dernier bloc chiffré ou l'IV si c'est le premier

        for(int i=0; i<4; i++) {
            block[i] ^= (blocks == 0) ? iv[i] : message[4 * (blocks - 1) + i];
        }


        // encrypt
        aes_encryption(block, aes128_extended_key);

 // replacer les données chiffrées dans le message
         for (int i=0; i<n; i++) {
            *(message + 4 * blocks + i) = block[i] >> (32 * (n-i) - remaining);
        }
    }
}

void aes_cbc_decrypt(uint32_t* message, int m_len, uint32_t aes128_extended_key[4*11], uint32_t iv[4]) {
   
    int blocks = m_len / 128;
    int remaining = m_len % 128;

    // parcourir chaque bloc en sens inverse (dechiff CBC)
    for (int i = blocks-1; i>=0; i--){
        uint32_t* block = message + 4 * i;



        // decrypt
        aes_decryption(block, aes128_extended_key);


        // XOR avec le précédent bloc chiffré ou l'IV pour le premier bloc
        if(i==0) {
            for(int j=0; j < 4; j++) {
                block[j] ^= iv[j];
            }


        } 
        
        else {
            for (int j =0; j< 4; j++) {
                block[j] ^= message[4 * (i - 1) + j];
            }
        }
    }

    // gerer les éventuels bits restants
    if (remaining>0){


        int n = (remaining + 31) / 32;  // calculer le nombre de mots de 32 bits nécessaires
        uint32_t block[4] = {0};

        // copier les bits restants dans le bloc temporaire
        for (int i=0; i<n; i++) {
            block[i] = *(message + 4 * (blocks - 1) + i);
        }



        // decrypt
        aes_decryption(block, aes128_extended_key);


        // XOR avec le prec bloc chiffrée ou l'IV
        for (int i=0; i<4; i++){
            block[i] ^= (blocks == 1) ? iv[i] : message[4 * (blocks - 2) + i];
        }


        // replacer les données déchiffrées dans le message
        for (int i=0; i<n; i++) {
            *(message + 4 * (blocks - 1) + i) = block[i] >> (32 * (n - i) - remaining);
        }
    }
}


int main() {


    uint32_t aes128_extended_key[4 * 11];


    uint32_t message[16] = {
0x11223344, 0x55667788, 0x99AABBCC, 0xDDEEFF00,
0xAABBCCDD, 0xEEFF0011, 0x22334455, 0x66778899,
0x55667788, 0x99AABBCC, 0xDDEEFF00, 0x11223344,
0x33445566, 0x778899AA, 0xBBCCDDEE, 0xFF001122

};


    printf("Message:\n");
    for(int i=0; i<16; i++) {
       
        printf("%08X ", message[i]);
       
       
        if ((i+1) % 4 == 0) {
            
            printf("\n");
        }
    }
    printf("\n");

    int m_len = 512; // Message length in bits
uint32_t iv[4] = {

    0xdeadbeef, 0xcafebabe, 0x8badf00d, 0xfeedface
};


    aes_cbc(message, m_len, aes128_extended_key,iv);


    printf("Resultat apres AES-CBC encrypt:\n");
    for(int i=0; i<16; i++) {
       
        printf("%08X ", message[i]);
        if ((i+1)%4 == 0) {
            printf("\n");
        }

    }


    aes_cbc_decrypt(message,m_len,aes128_extended_key,iv);
    printf("\n");
    printf("\n");


    printf("Resultat apres AES-CBC decrypt:\n");
    for (int i=0; i<16; i++){


        printf("%08X ", message[i]);
        if ((i+1)%4 == 0) {
            printf("\n");
        }
    }
}