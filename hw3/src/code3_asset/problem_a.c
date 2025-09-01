#include <stdio.h>
#include <string.h>

#define MAX_STUDENTS 3

// Define the Student structure
typedef struct {
    char name[50];
    int age;
    int id;
    char school[50];
} Student;

// Function to add a new student
void addStudent(Student students[], int *count) {
    if (*count >= MAX_STUDENTS) {
        printf("Maximum number of students reached. Cannot add more.\n");
        return;
    }

    Student newStudent;

    printf("Enter student's name: ");
    scanf(" %[^\n]", newStudent.name); // Read input including spaces

    printf("Enter student's age: ");
    scanf("%d", &newStudent.age);

    printf("Enter student's ID: ");
    scanf("%d", &newStudent.id);

    printf("Enter student's school: ");
    scanf(" %[^\n]", newStudent.school);

    students[*count] = newStudent;
    (*count)++;

    printf("Student added successfully!\n");
}

// Function to display all students
void displayStudents(Student students[], int count) {
    if (count == 0) {
        printf("No students to display.\n");
        return;
    }

    printf("\nList of Students:\n");
    for (int i = 0; i < count; i++) {
        printf("Student %d:\n", i + 1);
        printf("  Name: %s\n", students[i].name);
        printf("  Age: %d\n", students[i].age);
        printf("  ID: %d\n", students[i].id);
        printf("  School: %s\n", students[i].school);
    }
}

int main() {
    Student students[MAX_STUDENTS];
    int studentCount = 0;
    int choice;

    while (1) {
        printf("\nMenu:\n");
        printf("1. Add Student\n");
        printf("2. Display Students\n");
        printf("3. Exit\n");
        printf("Enter your choice: ");
        scanf("%d", &choice);

        switch (choice) {
            case 1:
                addStudent(students, &studentCount);
                break;
            case 2:
                displayStudents(students, studentCount);
                break;
            case 3:
                printf("Exiting program. Goodbye!\n");
                return 0;
            default:
                printf("Invalid choice. Please try again.\n");
        }
    }

    return 0;
}