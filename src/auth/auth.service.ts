// src/auth/auth.service.ts
import { BadRequestException, Injectable, UnauthorizedException } from '@nestjs/common';
import { UsersService } from '../users/users.service';
import { JwtService } from '@nestjs/jwt';
import { AuthDto } from './dto/auth.dto';
import * as argon2 from 'argon2';

@Injectable()
export class AuthService {
    constructor(
        private usersService: UsersService,
        private jwtService: JwtService,
    ) { }

    private normalizeEmail(email: string) {
        return email.trim().toLowerCase();
    }

    async signUp(dto: AuthDto) {
        const email = this.normalizeEmail(dto.email); //ตัดช่องว่างและแปลงเป็นตัวพิมพ์เล็ก
        const userExists = await this.usersService.findByEmail(email); //ตรวจสอบว่ามีผู้ใช้ที่มีอีเมลนี้อยู่แล้วหรือไม่
        if (userExists) throw new BadRequestException('Email นี้ถูกใช้งานแล้ว');

        const passwordHash = await argon2.hash(dto.password); //แฮชรหัสผ่านด้วย argon2 เข้ารหัสที่ปลอดภัย

        const newUser = await this.usersService.create({
            email,
            passwordHash,
        }); //สร้างผู้ใช้ใหม่ในฐานข้อมูล

        return this.signToken(String(newUser._id), newUser.email); //สร้างกุญแจ JWT สำหรับผู้ใช้ใหม่
    }

    async signIn(dto: AuthDto) {
        const email = this.normalizeEmail(dto.email); //ตัดช่องว่างและแปลงเป็นตัวพิมพ์เล็ก

        const user = await this.usersService.findByEmailWithPassword(email); //ค้นหาผู้ใช้ตามอีเมลรวมถึงแฮชของรหัสผ่าน
        if (!user) throw new UnauthorizedException('อีเมลหรือรหัสผ่านไม่ถูกต้อง'); //ถ้าไม่พบผู้ใช้ให้โยนข้อผิดพลาดการตรวจสอบสิทธิ์

        const passwordMatches = await argon2.verify(user.passwordHash, dto.password); //ตรวจสอบว่ารหัสผ่านที่ให้มาตรงกับแฮชที่เก็บไว้หรือไม่
        if (!passwordMatches) throw new UnauthorizedException('อีเมลหรือรหัสผ่านไม่ถูกต้อง'); //ถ้ารหัสผ่านไม่ตรงกันให้โยนข้อผิดพลาดการตรวจสอบสิทธิ์

        return this.signToken(String(user._id), user.email); //สร้างกุญแจ JWT สำหรับผู้ใช้ที่ลงชื่อเข้าใช้สำเร็จ
    }

    async signToken(userId: string, email: string) { //สร้างกุญแจ JWT
        const payload = { sub: userId, email };//กำหนดข้อมูลที่ต้องการเก็บในกุญแจ JWT
        const token = await this.jwtService.signAsync(payload);//สร้างกุญแจ JWT โดยใช้ JwtService

        return {
            access_token: token,//ส่งกลับกุญแจ JWT ในรูปแบบที่เหมาะสม
        };
    }
}
